using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Core;
using LockSuite.Service.Dns;
using LockSuite.Service.Network;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Updates;

public sealed class UpdateManager : IDisposable
{
    internal interface IUpdateProcess : IDisposable
    {
        bool HasExited { get; }
        int ExitCode { get; }
        Task WaitForExitAsync(CancellationToken ct = default);
    }

    private sealed class SystemUpdateProcess : IUpdateProcess
    {
        private readonly Process _process;
        public SystemUpdateProcess(Process process) => _process = process;
        public bool HasExited => _process.HasExited;
        public int ExitCode => _process.ExitCode;
        public Task WaitForExitAsync(CancellationToken ct = default) => _process.WaitForExitAsync(ct);
        public void Dispose() => _process.Dispose();
    }

    private sealed class PendingUpdateRecord
    {
        [JsonPropertyName("targetVersion")]
        public string TargetVersion { get; set; } = "";

        [JsonPropertyName("fromVersion")]
        public string FromVersion { get; set; } = "";

        [JsonPropertyName("launchedUtc")]
        public DateTimeOffset LaunchedUtc { get; set; }

        [JsonPropertyName("logPath")]
        public string? LogPath { get; set; }
    }

    internal enum CheckOutcome
    {
        UpToDate,
        Installed,
        AvailableDeferred,
        TransientFailure
    }

    private const string SumsAssetName = "SHA256SUMS.txt";
    private const string PendingUpdateFileName = "pending-update.json";
    private const long MinInstallerBytes = 1_000_000;

    private static readonly TimeSpan CheckInterval = TimeSpan.FromHours(4);
    private static readonly TimeSpan CaptivePortalDeferredRetryInterval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan NetworkReadyStaleThreshold = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan NetworkReadyDebounce = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan PendingUpdateVerifyGrace = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan AutoApplyFailureCooldown = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan[] FailureBackoffDelays =
    {
        TimeSpan.FromSeconds(30),
        TimeSpan.FromMinutes(2),
        TimeSpan.FromMinutes(10),
        TimeSpan.FromMinutes(30),
        TimeSpan.FromHours(4)
    };

    private readonly ILogger<UpdateManager> _logger;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly DnsResolver? _dnsResolver;
    private readonly string _repoOwner = "Locksuite";
    private readonly string _repoName = "Locksuite-Windows";
    private readonly SemaphoreSlim _updateLock = new(1, 1);
    private readonly SemaphoreSlim _wakeSignal = new(0, 1);
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly object _statusLock = new();
    private readonly object _loopLock = new();

    private Task? _loopTask;
    private Task? _activeCheckTask;
    private Func<bool>? _captivePortalActiveProvider;
    private int _consecutiveFailures;
    private DateTimeOffset? _lastSuccessfulCheckUtc;
    private DateTimeOffset _lastNetworkNotifyUtc = DateTimeOffset.MinValue;
    private string? _suppressedAutoInstallVersion;
    private DateTimeOffset _suppressedAutoInstallUntil = DateTimeOffset.MinValue;
    private int _disposed;

    private readonly UpdateStatusDto _status = new()
    {
        State = "Idle",
        CurrentVersion = Program.Version,
        CanRetryNow = true
    };

    private string? _updatesDirectoryOverride;

    internal string? UpdatesDirectoryOverride
    {
        get => _updatesDirectoryOverride;
        set
        {
            _updatesDirectoryOverride = value;
            LoadPendingUpdateState(resetIfMissing: true);
        }
    }

    internal string? LogsDirectoryOverride { get; set; }
    internal Func<DateTimeOffset> UtcNowProvider { get; set; } = () => DateTimeOffset.UtcNow;
    internal TimeSpan InitialDelay { get; set; } = TimeSpan.FromSeconds(15);
    internal TimeSpan ChunkInactivityTimeout { get; set; } = TimeSpan.FromSeconds(45);
    internal TimeSpan TotalDownloadTimeout { get; set; } = TimeSpan.FromMinutes(20);
    internal TimeSpan PreInstallNotifyDelay { get; set; } = TimeSpan.FromMilliseconds(3500);
    internal TimeSpan PostLaunchObserveDelay { get; set; } = TimeSpan.FromMilliseconds(1500);
    internal Func<ProcessStartInfo, IUpdateProcess?>? ProcessStarterOverride { get; set; }

    public UpdateManager(ILogger<UpdateManager> logger, HttpClient? httpClient = null, DnsResolver? dnsResolver = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _dnsResolver = dnsResolver;

        if (httpClient != null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                Proxy = null,
                ConnectTimeout = TimeSpan.FromSeconds(10),
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                ConnectCallback = ConnectWithFilterAsync
            };
            _httpClient = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromMinutes(25)
            };
            _httpClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("LockSuite-Updater", Program.Version));
            _ownsHttpClient = true;
        }

        LoadPendingUpdateState(resetIfMissing: false);
    }

    public UpdateStatusDto GetStatus()
    {
        lock (_statusLock)
        {
            return new UpdateStatusDto
            {
                State = _status.State,
                CurrentVersion = _status.CurrentVersion,
                AvailableVersion = _status.AvailableVersion,
                DownloadPercent = _status.DownloadPercent,
                LastCheckUtc = _status.LastCheckUtc,
                LastError = _status.LastError,
                CanRetryNow = _status.CanRetryNow
            };
        }
    }

    public void SetCaptivePortalActiveProvider(Func<bool> provider)
    {
        _captivePortalActiveProvider = provider;
    }

    public void NotifyNetworkReady()
    {
        if (Volatile.Read(ref _disposed) != 0) return;

        DateTimeOffset now = UtcNowProvider();
        bool shouldTrigger;

        lock (_statusLock)
        {
            if (Volatile.Read(ref _disposed) != 0) return;

            if (_lastNetworkNotifyUtc != DateTimeOffset.MinValue &&
                (now - _lastNetworkNotifyUtc) < NetworkReadyDebounce)
            {
                return;
            }

            if (_status.State is "Checking" or "Downloading" or "Verifying" or "Installing")
            {
                return;
            }

            bool portalActive = _captivePortalActiveProvider?.Invoke() == true;
            shouldTrigger = _status.State is "Failed" or "Idle"
                || (_status.State == "Available" && !portalActive)
                || !_lastSuccessfulCheckUtc.HasValue
                || (now - _lastSuccessfulCheckUtc.Value) > NetworkReadyStaleThreshold;

            if (!shouldTrigger) return;
        }

        if (shouldTrigger)
        {
            _logger.LogInformation("Red lista detectada: disparando verificación de actualización en segundo plano.");
            if (TriggerBackgroundCheck(applyIfAvailable: true, isAutomatic: true))
            {
                lock (_statusLock)
                {
                    _lastNetworkNotifyUtc = now;
                }
            }
        }
    }

    public Task<UpdateStatusDto> TriggerCheckNowAsync(bool applyIfAvailable = true)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return Task.FromResult(GetStatus());
        }

        TriggerBackgroundCheck(applyIfAvailable, isAutomatic: false);
        return Task.FromResult(GetStatus());
    }

    private bool TriggerBackgroundCheck(bool applyIfAvailable, bool isAutomatic)
    {
        if (Volatile.Read(ref _disposed) != 0) return false;

        bool acquired;
        try
        {
            acquired = _updateLock.Wait(0);
            if (!acquired)
            {
                bool alreadyTerminal;
                lock (_statusLock)
                {
                    alreadyTerminal = _status.State is not ("Checking" or "Downloading" or "Verifying" or "Installing");
                }
                if (alreadyTerminal)
                {
                    // El chequeo previo ya fijó estado terminal y está saliendo del finally: esperar brevemente.
                    acquired = _updateLock.Wait(200);
                }
            }
        }
        catch (ObjectDisposedException)
        {
            return false;
        }

        if (!acquired) return false;

        lock (_statusLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                try { _updateLock.Release(); } catch (ObjectDisposedException) { }
                return false;
            }

            SetStatusNoLock("Checking", availableVersion: _status.AvailableVersion, downloadPercent: null, lastError: null, canRetryNow: false);
        }

        var task = Task.Run(async () =>
        {
            try
            {
                await CheckAndApplyUpdateWithLockHeldAsync(applyIfAvailable, isAutomatic, _disposeCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Servicio deteniéndose
            }
            catch (ObjectDisposedException)
            {
                // Servicio deteniéndose
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error en verificación de actualización en segundo plano.");
            }
            finally
            {
                try { _updateLock.Release(); } catch (ObjectDisposedException) { }
            }
        }, CancellationToken.None);

        lock (_loopLock)
        {
            _activeCheckTask = task;
        }

        return true;
    }

    internal static bool IsAllowedUpdateHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        string clean = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (clean.Length == 0) return false;

        if (string.Equals(clean, "api.github.com", StringComparison.Ordinal) ||
            string.Equals(clean, "github.com", StringComparison.Ordinal) ||
            string.Equals(clean, "githubusercontent.com", StringComparison.Ordinal))
        {
            return true;
        }

        return clean.EndsWith(".githubusercontent.com", StringComparison.Ordinal);
    }

    private ValueTask<Stream> ConnectWithFilterAsync(SocketsHttpConnectionContext context, CancellationToken ct)
        => UpstreamHttpConnector.ConnectAsync(context, IsAllowedUpdateHost, _dnsResolver, "actualización", ct);

    public void StartPeriodicChecks()
    {
        if (Volatile.Read(ref _disposed) != 0) return;

        lock (_loopLock)
        {
            if (Volatile.Read(ref _disposed) != 0 || _loopTask != null) return;
            _loopTask = Task.Run(() => PeriodicLoopAsync(_disposeCts.Token), CancellationToken.None);
        }

        _logger.LogInformation("Actualizador automático iniciado. Próximo chequeo en {Delay}s.", (int)InitialDelay.TotalSeconds);
    }

    private async Task PeriodicLoopAsync(CancellationToken ct)
    {
        TimeSpan nextDelay = InitialDelay;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                bool signaled = await _wakeSignal.WaitAsync(nextDelay, ct).ConfigureAwait(false);
                if (ct.IsCancellationRequested) break;
                _ = signaled;

                // Si recién hubo un chequeo hace menos de 10s (p. ej. por NotifyNetworkReady), no repetir de inmediato.
                DateTimeOffset now = UtcNowProvider();
                DateTimeOffset? lastCheck;
                int failures;
                string currentState;
                lock (_statusLock)
                {
                    lastCheck = _status.LastCheckUtc;
                    failures = _consecutiveFailures;
                    currentState = _status.State;
                }
                if (lastCheck.HasValue && (now - lastCheck.Value) < TimeSpan.FromSeconds(10))
                {
                    nextDelay = failures > 0
                        ? GetBackoffDelayForFailure(failures)
                        : (currentState == "Available" ? CaptivePortalDeferredRetryInterval : CheckInterval);
                    continue;
                }

                CheckOutcome outcome;
                if (await _updateLock.WaitAsync(0, ct).ConfigureAwait(false))
                {
                    try
                    {
                        (_, outcome) = await CheckAndApplyUpdateWithLockHeldAsync(
                            applyIfAvailable: true,
                            isAutomatic: true,
                            ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        try { _updateLock.Release(); } catch (ObjectDisposedException) { }
                    }
                }
                else
                {
                    outcome = CheckOutcome.UpToDate;
                }

                nextDelay = ComputeNextDelay(outcome);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error en ciclo periódico de auto-actualización.");
                nextDelay = GetBackoffDelayForFailure(_consecutiveFailures + 1);
            }
        }
    }

    internal TimeSpan GetNextBackoffDelayForTests(int failureCount) => GetBackoffDelayForFailure(failureCount);

    private TimeSpan ComputeNextDelay(CheckOutcome outcome)
    {
        return outcome switch
        {
            CheckOutcome.UpToDate => CheckInterval,
            CheckOutcome.Installed => CheckInterval,
            CheckOutcome.AvailableDeferred => CaptivePortalDeferredRetryInterval,
            CheckOutcome.TransientFailure => GetBackoffDelayForFailure(_consecutiveFailures),
            _ => CheckInterval
        };
    }

    private static TimeSpan GetBackoffDelayForFailure(int failureCount)
    {
        if (failureCount <= 0) return FailureBackoffDelays[0];
        int idx = Math.Min(failureCount - 1, FailureBackoffDelays.Length - 1);
        return FailureBackoffDelays[idx];
    }

    public async Task<bool> CheckAndApplyUpdateAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposed) != 0) return false;

        CancellationToken disposeToken;
        try
        {
            disposeToken = _disposeCts.Token;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, disposeToken);
        CancellationToken ct = linkedCts.Token;

        bool acquired;
        try
        {
            acquired = await _updateLock.WaitAsync(0, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }

        if (!acquired)
        {
            _logger.LogInformation("Ya hay una verificación o descarga de actualización en curso.");
            return false;
        }

        try
        {
            var (applied, _) = await CheckAndApplyUpdateWithLockHeldAsync(
                applyIfAvailable: true,
                isAutomatic: false,
                ct).ConfigureAwait(false);
            return applied;
        }
        finally
        {
            try { _updateLock.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task<(bool Applied, CheckOutcome Outcome)> CheckAndApplyUpdateWithLockHeldAsync(
        bool applyIfAvailable,
        bool isAutomatic,
        CancellationToken ct)
    {
        string? targetPath = null;
        string? partPath = null;
        bool installerLaunched = false;

        SetCheckingStatus();

        try
        {
            _logger.LogInformation("Verificando si hay nuevas actualizaciones en GitHub ({Owner}/{Repo})...", _repoOwner, _repoName);

            string apiUrl = $"https://api.github.com/repos/{_repoOwner}/{_repoName}/releases/latest";
            using var request = CreateRequest(HttpMethod.Get, apiUrl);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github.v3+json"));

            using var apiTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            apiTimeoutCts.CancelAfter(TimeSpan.FromSeconds(30));

            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, apiTimeoutCts.Token).ConfigureAwait(false);
            if (!ValidateResponseUri(response, "API de actualización"))
            {
                return RecordFailureResult("La respuesta de actualización redirigió a un host o esquema no permitido.");
            }

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("GitHub API devolvió código {StatusCode} al buscar actualizaciones.", response.StatusCode);
                return RecordFailureResult($"El servidor de actualizaciones respondió HTTP {(int)response.StatusCode}.");
            }

            await using var contentStream = await response.Content.ReadAsStreamAsync(apiTimeoutCts.Token).ConfigureAwait(false);
            using var jsonDoc = await JsonDocument.ParseAsync(contentStream, cancellationToken: apiTimeoutCts.Token).ConfigureAwait(false);
            var root = jsonDoc.RootElement;

            if (!root.TryGetProperty("tag_name", out var tagElem))
            {
                _logger.LogWarning("Respuesta de GitHub Release no contiene 'tag_name'.");
                return RecordFailureResult("La respuesta de actualización no contiene versión.");
            }

            string tagName = tagElem.GetString() ?? "";
            string cleanRemoteVersion = tagName.TrimStart('v', 'V');

            if (!Version.TryParse(cleanRemoteVersion, out var remoteVer) ||
                !Version.TryParse(Program.Version, out var currentVer))
            {
                _logger.LogWarning("No se pudo comparar versiones: Remota='{Remote}', Local='{Local}'", cleanRemoteVersion, Program.Version);
                return RecordFailureResult("Formato de versión inválido en el release.");
            }

            if (remoteVer <= currentVer)
            {
                _logger.LogInformation("LockSuite está actualizado a la última versión (v{Current}).", Program.Version);
                RecordUpToDateResult();
                return (false, CheckOutcome.UpToDate);
            }

            _logger.LogInformation("Nueva versión detectada: v{Remote} (actual: v{Current}). Buscando instalador...", remoteVer, currentVer);

            if (!applyIfAvailable)
            {
                RecordAvailableResult(cleanRemoteVersion);
                return (false, CheckOutcome.AvailableDeferred);
            }

            if (isAutomatic && IsAutoApplySuppressedForVersion(cleanRemoteVersion))
            {
                _logger.LogWarning("Auto-aplicación de v{Version} en enfriamiento tras fallo previo; queda disponible para reintento manual.", cleanRemoteVersion);
                RecordAvailableResult(cleanRemoteVersion);
                return (false, CheckOutcome.AvailableDeferred);
            }

            if (isAutomatic && _captivePortalActiveProvider?.Invoke() == true)
            {
                _logger.LogInformation("Portal cautivo activo: se posterga la instalación automática de v{Version}.", cleanRemoteVersion);
                RecordAvailableResult(cleanRemoteVersion);
                return (false, CheckOutcome.AvailableDeferred);
            }

            SelectReleaseAssets(root, cleanRemoteVersion, out string? assetName, out string? downloadUrl, out string? sumsUrl);

            if (string.IsNullOrEmpty(downloadUrl) || string.IsNullOrEmpty(assetName))
            {
                _logger.LogWarning("El release v{Version} no contiene un ejecutable de instalador válido.", remoteVer);
                return RecordFailureResult($"El release v{cleanRemoteVersion} no contiene instalador válido.", cleanRemoteVersion);
            }

            if (!TryValidateHttpsAllowedUri(downloadUrl, out var downloadUri))
            {
                _logger.LogError("URL de descarga rechazada por seguridad (se requiere HTTPS y host permitido): {Url}", downloadUrl);
                return RecordFailureResult("URL de descarga de actualización rechazada por política de seguridad.", cleanRemoteVersion);
            }

            if (string.IsNullOrEmpty(sumsUrl))
            {
                _logger.LogError("El release v{Version} no incluye {Sums}: se aborta la actualización por política de seguridad.", remoteVer, SumsAssetName);
                return RecordFailureResult($"El release v{cleanRemoteVersion} no incluye {SumsAssetName}.", cleanRemoteVersion);
            }

            if (!TryValidateHttpsAllowedUri(sumsUrl, out var sumsUri))
            {
                _logger.LogError("URL de {Sums} rechazada por seguridad (se requiere HTTPS y host permitido): {Url}", SumsAssetName, sumsUrl);
                return RecordFailureResult($"URL de {SumsAssetName} rechazada por política de seguridad.", cleanRemoteVersion);
            }

            string updatesDir = GetUpdatesDirectory();
            Directory.CreateDirectory(updatesDir);
            CleanupOldInstallers(updatesDir);

            targetPath = Path.Combine(updatesDir, assetName);
            partPath = targetPath + ".part";
            TryDeleteFile(partPath);

            _logger.LogInformation("Descargando actualización desde {Url} hacia {Path}...", downloadUri, partPath);
            UpdateProgressStatus("Downloading", cleanRemoteVersion, 0);

            await DownloadToPartFileWithTimeoutAsync(downloadUri!, partPath, cleanRemoteVersion, ct).ConfigureAwait(false);

            var partInfo = new FileInfo(partPath);
            if (!partInfo.Exists || partInfo.Length < MinInstallerBytes)
            {
                _logger.LogError("El archivo descargado en {Path} es inválido o incompleto ({Size} bytes).", partPath, partInfo.Exists ? partInfo.Length : 0);
                TryDeleteFile(partPath);
                return RecordFailureResult("El instalador descargado está incompleto o dañado.", cleanRemoteVersion);
            }

            UpdateProgressStatus("Verifying", cleanRemoteVersion, 100);

            string? sumsText = await TryDownloadTextAsync(sumsUri!, ct).ConfigureAwait(false);
            if (sumsText == null)
            {
                _logger.LogError("No se pudo descargar {Sums}; se aborta la actualización por seguridad.", SumsAssetName);
                TryDeleteFile(partPath);
                return RecordFailureResult($"No se pudo descargar {SumsAssetName} para verificar la actualización.", cleanRemoteVersion);
            }

            if (!TryGetExpectedSha256(sumsText, assetName, out string expected))
            {
                _logger.LogError("{Sums} no contiene un hash válido para {Asset}; se aborta la actualización.", SumsAssetName, assetName);
                TryDeleteFile(partPath);
                return RecordFailureResult($"{SumsAssetName} no contiene un hash SHA-256 válido.", cleanRemoteVersion);
            }

            string actual = ComputeSha256(partPath);
            if (!string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogError("Hash SHA-256 NO coincide para {Asset}. Esperado={Expected} Actual={Actual}. Se aborta la actualización.",
                    assetName, expected, actual);
                TryDeleteFile(partPath);
                return RecordFailureResult("La verificación de integridad SHA-256 falló.", cleanRemoteVersion);
            }
            _logger.LogInformation("Integridad verificada (SHA-256 OK) para {Asset}.", assetName);

            File.Move(partPath, targetPath, overwrite: true);

            // Re-verificar portal cautivo justo antes de ejecutar el instalador (pudo activarse durante la descarga).
            if (isAutomatic && _captivePortalActiveProvider?.Invoke() == true)
            {
                _logger.LogInformation("Portal cautivo se activó durante la descarga: se posterga la ejecución del instalador v{Version}.", cleanRemoteVersion);
                RecordAvailableResult(cleanRemoteVersion);
                return (false, CheckOutcome.AvailableDeferred);
            }

            // Notificar a UIs abiertas que va a iniciar la instalación para que preparen su re-abridor.
            UpdateProgressStatus("Installing", cleanRemoteVersion, 100, canRetryNow: false);
            if (PreInstallNotifyDelay > TimeSpan.Zero)
            {
                await Task.Delay(PreInstallNotifyDelay, ct).ConfigureAwait(false);
            }

            string logsDir = GetLogsDirectory();
            Directory.CreateDirectory(logsDir);
            string setupLogPath = Path.Combine(logsDir, "setup-update.log");
            string pendingPath = Path.Combine(updatesDir, PendingUpdateFileName);

            WritePendingUpdateRecord(pendingPath, new PendingUpdateRecord
            {
                TargetVersion = cleanRemoteVersion,
                FromVersion = Program.Version,
                LaunchedUtc = UtcNowProvider(),
                LogPath = setupLogPath
            });

            _logger.LogInformation("Instalador listo ({Size:N0} bytes). Ejecutando actualización silenciosa...", new FileInfo(targetPath).Length);

            var psi = new ProcessStartInfo
            {
                FileName = targetPath,
                Arguments = $"/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=\"{setupLogPath}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };

            IUpdateProcess? proc = null;
            try
            {
                if (ProcessStarterOverride != null)
                {
                    proc = ProcessStarterOverride(psi);
                }
                else
                {
                    var p = Process.Start(psi);
                    if (p != null) proc = new SystemUpdateProcess(p);
                }

                if (proc == null)
                {
                    TryDeleteFile(pendingPath);
                    _logger.LogError("Process.Start devolvió null al lanzar el instalador de actualización.");
                    return RecordFailureResult("No se pudo iniciar el instalador de actualización.", cleanRemoteVersion);
                }

                // El instalador ya quedó lanzado: incluso si detiene este servicio dentro de PostLaunchObserveDelay,
                // debemos conservar pending-update.json para verificar la versión tras el reinicio del servicio.
                installerLaunched = true;

                using (proc)
                {
                    if (PostLaunchObserveDelay > TimeSpan.Zero)
                    {
                        using var obsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        obsCts.CancelAfter(PostLaunchObserveDelay);
                        try
                        {
                            await proc.WaitForExitAsync(obsCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                        {
                            // Sigue corriendo después de la ventana breve: esperado en actualización normal.
                        }
                    }

                    if (proc.HasExited && proc.ExitCode != 0)
                    {
                        int exitCode = proc.ExitCode;
                        TryDeleteFile(pendingPath);
                        _logger.LogError("El instalador de actualización terminó prematuramente con código {Code}. Log: {LogPath}", exitCode, setupLogPath);
                        return RecordFailureResult($"El instalador salió con código {exitCode}. Revisá setup-update.log.", cleanRemoteVersion);
                    }
                }

                RecordInstalledResult(cleanRemoteVersion);
                _logger.LogInformation("Instalador de LockSuite lanzado con éxito para actualización a v{Version}.", remoteVer);
                return (true, CheckOutcome.Installed);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                if (!installerLaunched)
                {
                    TryDeleteFile(pendingPath);
                }
                throw;
            }
            catch (Exception ex)
            {
                TryDeleteFile(pendingPath);
                _logger.LogError(ex, "Error al iniciar u observar el instalador de actualización.");
                return RecordFailureResult($"Error al iniciar el instalador: {ex.Message}", cleanRemoteVersion);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            if (partPath != null) TryDeleteFile(partPath);
            if (targetPath != null && !installerLaunched) TryDeleteFile(targetPath);
            RestoreStatusAfterCancel();
            return (false, CheckOutcome.TransientFailure);
        }
        catch (OperationCanceledException)
        {
            if (partPath != null) TryDeleteFile(partPath);
            if (targetPath != null && !installerLaunched) TryDeleteFile(targetPath);
            _logger.LogWarning("Tiempo de espera agotado o descarga estancada durante la auto-actualización.");
            return RecordFailureResult("La descarga de la actualización expiró por inactividad o tiempo límite.");
        }
        catch (Exception ex)
        {
            if (partPath != null) TryDeleteFile(partPath);
            if (targetPath != null && !installerLaunched) TryDeleteFile(targetPath);
            _logger.LogError(ex, "Fallo durante la auto-actualización de LockSuite.");
            return RecordFailureResult($"Error al buscar o descargar actualización: {ex.Message}");
        }
    }

    private async Task DownloadToPartFileWithTimeoutAsync(
        Uri downloadUri,
        string partPath,
        string cleanRemoteVersion,
        CancellationToken ct)
    {
        using var totalCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        totalCts.CancelAfter(TotalDownloadTimeout);

        using var downloadReq = CreateRequest(HttpMethod.Get, downloadUri.ToString());
        using var downloadResp = await _httpClient.SendAsync(downloadReq, HttpCompletionOption.ResponseHeadersRead, totalCts.Token).ConfigureAwait(false);

        if (!ValidateResponseUri(downloadResp, "descarga de instalador"))
        {
            throw new HttpRequestException("La descarga redirigió a un host o esquema no permitido.");
        }

        downloadResp.EnsureSuccessStatusCode();

        long? contentLength = downloadResp.Content.Headers.ContentLength;
        await using var netStream = await downloadResp.Content.ReadAsStreamAsync(totalCts.Token).ConfigureAwait(false);
        await using var fileStream = new FileStream(
            partPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 81_920,
            useAsync: true);

        byte[] buffer = new byte[81_920];
        long totalRead = 0;
        int lastPercent = 0;

        while (true)
        {
            using var chunkCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);
            chunkCts.CancelAfter(ChunkInactivityTimeout);

            int read = await netStream.ReadAsync(buffer.AsMemory(0, buffer.Length), chunkCts.Token).ConfigureAwait(false);
            if (read == 0) break;

            await fileStream.WriteAsync(buffer.AsMemory(0, read), totalCts.Token).ConfigureAwait(false);
            totalRead += read;

            if (contentLength is > 0)
            {
                int pct = (int)Math.Clamp((totalRead * 100L) / contentLength.Value, 0, 100);
                if (pct != lastPercent)
                {
                    lastPercent = pct;
                    UpdateProgressStatus("Downloading", cleanRemoteVersion, pct);
                }
            }
        }

        await fileStream.FlushAsync(totalCts.Token).ConfigureAwait(false);
        UpdateProgressStatus("Downloading", cleanRemoteVersion, 100);
    }

    private HttpRequestMessage CreateRequest(HttpMethod method, string url)
    {
        var req = new HttpRequestMessage(method, url);
        if (!_ownsHttpClient)
        {
            req.Headers.UserAgent.Add(new ProductInfoHeaderValue("LockSuite-Updater", Program.Version));
        }
        return req;
    }

    private bool ValidateResponseUri(HttpResponseMessage response, string label)
    {
        var finalUri = response.RequestMessage?.RequestUri;
        if (finalUri == null) return true;

        if (!string.Equals(finalUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !IsAllowedUpdateHost(finalUri.Host))
        {
            _logger.LogError("Redirección de {Label} bloqueada hacia URL no permitida: {Uri}", label, finalUri);
            return false;
        }
        return true;
    }

    private static bool TryValidateHttpsAllowedUri(string url, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out uri)) return false;
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
        return IsAllowedUpdateHost(uri.Host);
    }

    private static void SelectReleaseAssets(
        JsonElement root,
        string cleanRemoteVersion,
        out string? assetName,
        out string? downloadUrl,
        out string? sumsUrl)
    {
        assetName = null;
        downloadUrl = null;
        sumsUrl = null;

        string expectedExactName = $"LockSuiteSetup-{cleanRemoteVersion}.exe";
        string? fallbackName = null;
        string? fallbackUrl = null;

        if (!root.TryGetProperty("assets", out var assetsElem) || assetsElem.ValueKind != JsonValueKind.Array)
            return;

        foreach (var asset in assetsElem.EnumerateArray())
        {
            if (!asset.TryGetProperty("name", out var nameProp) ||
                !asset.TryGetProperty("browser_download_url", out var urlProp))
                continue;

            string rawName = nameProp.GetString() ?? "";
            string url = urlProp.GetString() ?? "";

            // Rechazar nombres con separadores de ruta o traversal
            if (string.IsNullOrWhiteSpace(rawName) ||
                rawName.IndexOfAny(new[] { '/', '\\' }) >= 0 ||
                rawName.Contains("..", StringComparison.Ordinal))
            {
                continue;
            }

            if (rawName.Equals(SumsAssetName, StringComparison.OrdinalIgnoreCase))
            {
                sumsUrl = url;
            }
            else if (rawName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                if (rawName.Equals(expectedExactName, StringComparison.OrdinalIgnoreCase))
                {
                    assetName = rawName;
                    downloadUrl = url;
                }
                else if (fallbackName == null &&
                         rawName.Contains("LockSuiteSetup", StringComparison.OrdinalIgnoreCase))
                {
                    fallbackName = rawName;
                    fallbackUrl = url;
                }
            }
        }

        if (assetName == null)
        {
            assetName = fallbackName;
            downloadUrl = fallbackUrl;
        }
    }

    private string GetUpdatesDirectory()
        => !string.IsNullOrWhiteSpace(UpdatesDirectoryOverride)
            ? UpdatesDirectoryOverride!
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "LockSuite",
                "updates");

    private string GetLogsDirectory()
        => !string.IsNullOrWhiteSpace(LogsDirectoryOverride)
            ? LogsDirectoryOverride!
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "LockSuite",
                "logs");

    internal void LoadPendingUpdateState(bool resetIfMissing = false)
    {
        try
        {
            string updatesDir = GetUpdatesDirectory();
            string pendingPath = Path.Combine(updatesDir, PendingUpdateFileName);

            if (!File.Exists(pendingPath))
            {
                if (resetIfMissing)
                {
                    lock (_statusLock)
                    {
                        if (_status.State == "Failed" && _status.LastError != null &&
                            _status.LastError.Contains("setup-update.log", StringComparison.OrdinalIgnoreCase))
                        {
                            SetStatusNoLock("Idle", availableVersion: null, downloadPercent: null, lastError: null, canRetryNow: true);
                        }
                        _suppressedAutoInstallVersion = null;
                        _suppressedAutoInstallUntil = DateTimeOffset.MinValue;
                    }
                }
                return;
            }

            string json = File.ReadAllText(pendingPath);
            var rec = JsonSerializer.Deserialize<PendingUpdateRecord>(json);
            if (rec == null || string.IsNullOrWhiteSpace(rec.TargetVersion))
            {
                TryDeleteFile(pendingPath);
                return;
            }

            string targetClean = rec.TargetVersion.TrimStart('v', 'V');
            if (!Version.TryParse(targetClean, out var targetVer) ||
                !Version.TryParse(Program.Version, out var currentVer))
            {
                TryDeleteFile(pendingPath);
                return;
            }

            if (currentVer >= targetVer)
            {
                _logger.LogInformation("Actualización a v{Version} completada tras reinicio; limpiando instaladores viejos.", targetClean);
                TryDeleteFile(pendingPath);
                CleanupOldInstallers(updatesDir);
                lock (_statusLock)
                {
                    SetStatusNoLock("Idle", availableVersion: null, downloadPercent: null, lastError: null, canRetryNow: true);
                }
                return;
            }

            TimeSpan elapsed = UtcNowProvider() - rec.LaunchedUtc;
            if (elapsed > PendingUpdateVerifyGrace)
            {
                string msg = $"La actualización a v{targetClean} no se completó. Revisá setup-update.log o reintentá manualmente.";
                _logger.LogError("Pending update detectado sin completar tras {Elapsed}s: {Msg}", (int)elapsed.TotalSeconds, msg);
                TryDeleteFile(pendingPath);
                lock (_statusLock)
                {
                    SetStatusNoLock("Failed", availableVersion: targetClean, downloadPercent: null, lastError: msg, canRetryNow: true);
                    _suppressedAutoInstallVersion = targetClean;
                    _suppressedAutoInstallUntil = UtcNowProvider().Add(AutoApplyFailureCooldown);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error al inspeccionar pending-update.json.");
        }
    }

    private static void WritePendingUpdateRecord(string pendingPath, PendingUpdateRecord record)
    {
        try
        {
            string tmp = pendingPath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(record));
            File.Move(tmp, pendingPath, overwrite: true);
        }
        catch { /* best-effort */ }
    }

    private bool IsAutoApplySuppressedForVersion(string cleanRemoteVersion)
    {
        lock (_statusLock)
        {
            return !string.IsNullOrEmpty(_suppressedAutoInstallVersion) &&
                   string.Equals(_suppressedAutoInstallVersion, cleanRemoteVersion, StringComparison.OrdinalIgnoreCase) &&
                   UtcNowProvider() < _suppressedAutoInstallUntil;
        }
    }

    private void SetCheckingStatus()
    {
        lock (_statusLock)
        {
            SetStatusNoLock("Checking", availableVersion: _status.AvailableVersion, downloadPercent: null, lastError: null, canRetryNow: false);
        }
    }

    private void UpdateProgressStatus(string state, string availableVersion, int? percent, bool canRetryNow = false)
    {
        lock (_statusLock)
        {
            SetStatusNoLock(state, availableVersion, percent, lastError: null, canRetryNow: canRetryNow);
        }
    }

    private void RecordUpToDateResult()
    {
        DateTimeOffset now = UtcNowProvider();
        lock (_statusLock)
        {
            _consecutiveFailures = 0;
            _lastSuccessfulCheckUtc = now;
            _status.LastCheckUtc = now;
            SetStatusNoLock("UpToDate", availableVersion: null, downloadPercent: null, lastError: null, canRetryNow: true);
        }
    }

    private void RecordAvailableResult(string cleanRemoteVersion)
    {
        DateTimeOffset now = UtcNowProvider();
        lock (_statusLock)
        {
            _consecutiveFailures = 0;
            _lastSuccessfulCheckUtc = now;
            _status.LastCheckUtc = now;
            SetStatusNoLock("Available", availableVersion: cleanRemoteVersion, downloadPercent: null, lastError: null, canRetryNow: true);
        }
    }

    private void RecordInstalledResult(string cleanRemoteVersion)
    {
        DateTimeOffset now = UtcNowProvider();
        lock (_statusLock)
        {
            _consecutiveFailures = 0;
            _lastSuccessfulCheckUtc = now;
            _status.LastCheckUtc = now;
            _suppressedAutoInstallVersion = null;
            _suppressedAutoInstallUntil = DateTimeOffset.MinValue;
            SetStatusNoLock("Installing", availableVersion: cleanRemoteVersion, downloadPercent: 100, lastError: null, canRetryNow: false);
        }
    }

    private (bool Applied, CheckOutcome Outcome) RecordFailureResult(string errorMessage, string? availableVersion = null)
    {
        DateTimeOffset now = UtcNowProvider();
        lock (_statusLock)
        {
            _consecutiveFailures++;
            _status.LastCheckUtc = now;
            SetStatusNoLock(
                "Failed",
                availableVersion: availableVersion ?? _status.AvailableVersion,
                downloadPercent: null,
                lastError: errorMessage,
                canRetryNow: true);
        }
        return (false, CheckOutcome.TransientFailure);
    }

    private void RestoreStatusAfterCancel()
    {
        lock (_statusLock)
        {
            if (_status.State is "Checking" or "Downloading" or "Verifying" or "Installing")
            {
                SetStatusNoLock("Idle", availableVersion: _status.AvailableVersion, downloadPercent: null, lastError: null, canRetryNow: true);
            }
        }
    }

    private void SetStatusNoLock(string state, string? availableVersion, int? downloadPercent, string? lastError, bool canRetryNow)
    {
        _status.State = state;
        _status.CurrentVersion = Program.Version;
        _status.AvailableVersion = availableVersion;
        _status.DownloadPercent = downloadPercent;
        _status.LastError = lastError;
        _status.CanRetryNow = canRetryNow;
    }

    private async Task<string?> TryDownloadTextAsync(Uri uri, CancellationToken ct)
    {
        try
        {
            using var req = CreateRequest(HttpMethod.Get, uri.ToString());
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(30));

            using var resp = await _httpClient.SendAsync(req, timeoutCts.Token).ConfigureAwait(false);
            if (!ValidateResponseUri(resp, SumsAssetName)) return null;
            if (!resp.IsSuccessStatusCode) return null;
            return await resp.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudo descargar el texto de {Url}.", uri);
            return null;
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch { /* best-effort */ }
    }

    private static void CleanupOldInstallers(string updatesDir)
    {
        try
        {
            foreach (var old in Directory.GetFiles(updatesDir, "*.exe"))
            {
                try { File.Delete(old); } catch { /* en uso o sin permiso: ignorar */ }
            }
            foreach (var part in Directory.GetFiles(updatesDir, "*.part"))
            {
                try { File.Delete(part); } catch { }
            }
        }
        catch { /* best-effort */ }
    }

    /// <summary>Calcula el SHA-256 de un archivo como cadena hex en minúsculas.</summary>
    internal static string ComputeSha256(string filePath)
    {
        using var sha = SHA256.Create();
        using var fs = File.OpenRead(filePath);
        byte[] hash = sha.ComputeHash(fs);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    /// <summary>
    /// Extrae el hash esperado para un asset desde el texto de un SHA256SUMS.txt.
    /// Acepta el formato clásico "&lt;hash&gt;  &lt;nombre&gt;" (dos espacios) y "&lt;hash&gt; *&lt;nombre&gt;".
    /// </summary>
    internal static bool TryGetExpectedSha256(string sumsText, string assetName, out string hash)
    {
        hash = "";
        if (string.IsNullOrEmpty(sumsText)) return false;

        foreach (var rawLine in sumsText.Replace("\r", "").Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;

            var parts = line.Split(new[] { ' ', '\t' }, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;

            var name = parts[1].Trim().TrimStart('*').Trim();
            if (string.Equals(name, assetName, StringComparison.OrdinalIgnoreCase))
            {
                string candidate = parts[0].Trim().ToLowerInvariant();
                if (candidate.Length == 64 && candidate.All(IsHexDigit))
                {
                    hash = candidate;
                    return true;
                }
                return false;
            }
        }
        return false;
    }

    private static bool IsHexDigit(char c)
        => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;

        try { _disposeCts.Cancel(); } catch (ObjectDisposedException) { }
        try { _wakeSignal.Release(); } catch { }

        Task? loopTask;
        Task? activeCheckTask;
        lock (_loopLock)
        {
            loopTask = _loopTask;
            activeCheckTask = _activeCheckTask;
        }

        try
        {
            var tasks = new List<Task>(2);
            if (loopTask != null) tasks.Add(loopTask);
            if (activeCheckTask != null) tasks.Add(activeCheckTask);
            if (tasks.Count > 0)
            {
                Task.WhenAll(tasks).Wait(TimeSpan.FromSeconds(2));
            }
        }
        catch { }

        if (_ownsHttpClient)
        {
            try { _httpClient.Dispose(); } catch (ObjectDisposedException) { }
        }
        try { _updateLock.Dispose(); } catch (ObjectDisposedException) { }
        try { _wakeSignal.Dispose(); } catch (ObjectDisposedException) { }
        try { _disposeCts.Dispose(); } catch (ObjectDisposedException) { }
    }
}
