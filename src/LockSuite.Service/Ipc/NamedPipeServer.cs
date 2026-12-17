using System;
using System.Collections.Concurrent;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Core;
using LockSuite.Service.Browsers;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Feedback;
using LockSuite.Service.Learning;
using LockSuite.Service.Proxy;
using LockSuite.Service.Security;
using LockSuite.Service.Trial;
using LockSuite.Service.Updates;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Ipc;

public sealed class NamedPipeServer : IDisposable
{
    private const int MaxRequestLineChars = IpcConstants.MaxRequestLineChars; // 512 KB máx por petición (cierra DoS OOM)
    private const int MaxConcurrentClients = 32;

    private static readonly TimeSpan ClientReadTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RequestExecutionTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan ClientWriteTimeout = TimeSpan.FromSeconds(5);

    private readonly ILogger<NamedPipeServer> _logger;
    private readonly ConfigManager _configManager;
    private readonly SecurityManager _securityManager;
    private readonly IWfpManager _wfpManager;
    private readonly DnsResolver _dnsResolver;
    private readonly LearningManager _learningManager;
    private readonly TrialManager? _trialManager;
    private readonly LockSuite.Service.CaptivePortal.CaptivePortalManager? _captivePortal;
    private readonly SniProxy? _sniProxy;
    private readonly DnsConfigurator? _dnsConfigurator;
    private readonly FeedbackManager? _feedbackManager;
    private readonly UpdateManager? _updateManager;
    private readonly BrowserExtensionPolicyManager? _extensionPolicyManager;
    private readonly string _pipeName;

    private readonly object _lifecycleLock = new();
    private readonly ConcurrentDictionary<Task, byte> _clientTasks = new();
    private CancellationTokenSource? _cts;
    private Task? _serverTask;
    private int _activeClients;
    private bool _disposed;

    public NamedPipeServer(
        ILogger<NamedPipeServer> logger,
        ConfigManager configManager,
        SecurityManager securityManager,
        IWfpManager wfpManager,
        DnsResolver dnsResolver,
        LearningManager learningManager,
        TrialManager? trialManager = null,
        string? pipeName = null,
        LockSuite.Service.CaptivePortal.CaptivePortalManager? captivePortal = null,
        SniProxy? sniProxy = null,
        DnsConfigurator? dnsConfigurator = null,
        FeedbackManager? feedbackManager = null,
        UpdateManager? updateManager = null,
        BrowserExtensionPolicyManager? extensionPolicyManager = null)
    {
        _logger = logger;
        _configManager = configManager;
        _securityManager = securityManager;
        _wfpManager = wfpManager;
        _dnsResolver = dnsResolver;
        _learningManager = learningManager;
        _trialManager = trialManager;
        _captivePortal = captivePortal;
        _sniProxy = sniProxy;
        _dnsConfigurator = dnsConfigurator;
        _feedbackManager = feedbackManager;
        _updateManager = updateManager;
        _extensionPolicyManager = extensionPolicyManager;
        _pipeName = pipeName ?? IpcConstants.PipeName;
    }

    public void Start()
    {
        lock (_lifecycleLock)
        {
            if (_disposed || _serverTask != null) return;

            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            _serverTask = Task.Run(() => ServerLoopAsync(token), CancellationToken.None);
        }

        _logger.LogInformation("Servidor IPC de Named Pipe iniciado en '{PipeName}'", _pipeName);
    }

    public void Stop()
    {
        StopInternal(disposeCts: false);
        _logger.LogInformation("Servidor IPC de Named Pipe detenido");
    }

    private void StopInternal(bool disposeCts)
    {
        CancellationTokenSource? ctsToCancel;
        Task? serverTask;
        Task[] clientTasks;

        lock (_lifecycleLock)
        {
            ctsToCancel = _cts;
            serverTask = _serverTask;
            clientTasks = _clientTasks.Keys.ToArray();
            _serverTask = null;
            if (disposeCts)
            {
                _cts = null;
            }
        }

        if (ctsToCancel != null)
        {
            try { ctsToCancel.Cancel(); } catch (ObjectDisposedException) { }
        }

        try
        {
            var waitList = clientTasks.Append(serverTask).Where(t => t != null).Cast<Task>().ToArray();
            if (waitList.Length > 0)
            {
                Task.WhenAll(waitList).Wait(TimeSpan.FromSeconds(2));
            }
        }
        catch { }

        if (disposeCts && ctsToCancel != null)
        {
            try { ctsToCancel.Dispose(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task ServerLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            NamedPipeServerStream? pipeServer = null;
            bool handedOff = false;

            try
            {
                pipeServer = CreatePipeServer(_pipeName, _logger);
                await pipeServer.WaitForConnectionAsync(token).ConfigureAwait(false);

                if (Interlocked.Increment(ref _activeClients) > MaxConcurrentClients)
                {
                    Interlocked.Decrement(ref _activeClients);
                    try { pipeServer.Dispose(); } catch { }
                    pipeServer = null;
                    await Task.Delay(50, token).ConfigureAwait(false);
                    continue;
                }

                var clientPipe = pipeServer;
                handedOff = true;
                Task clientTask = Task.Run(async () =>
                {
                    try
                    {
                        using (clientPipe)
                        {
                            await HandleClientAsync(clientPipe, token).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        Interlocked.Decrement(ref _activeClients);
                    }
                }, CancellationToken.None);

                _clientTasks.TryAdd(clientTask, 0);
                _ = clientTask.ContinueWith(
                    static (t, state) => ((ConcurrentDictionary<Task, byte>)state!).TryRemove(t, out _),
                    _clientTasks,
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                if (!token.IsCancellationRequested)
                {
                    _logger.LogWarning(ex, "Error en el bucle del servidor Named Pipe");
                    try { await Task.Delay(200, token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                }
            }
            finally
            {
                if (!handedOff && pipeServer != null)
                {
                    try { pipeServer.Dispose(); } catch { }
                }
            }
        }
    }

    private static NamedPipeServerStream CreatePipeServer(string pipeName, ILogger? logger = null)
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var ps = new PipeSecurity();
                var sidWorld = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                ps.AddAccessRule(new PipeAccessRule(sidWorld, PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions, AccessControlType.Allow));

                var sidSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                ps.AddAccessRule(new PipeAccessRule(sidSystem, PipeAccessRights.FullControl, AccessControlType.Allow));

                var sidAdmins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                ps.AddAccessRule(new PipeAccessRule(sidAdmins, PipeAccessRights.FullControl, AccessControlType.Allow));

                var current = WindowsIdentity.GetCurrent();
                if (current.User != null && !current.User.Equals(sidSystem) && !current.User.Equals(sidAdmins))
                {
                    ps.AddAccessRule(new PipeAccessRule(current.User, PipeAccessRights.FullControl, AccessControlType.Allow));
                }

                return NamedPipeServerStreamAcl.Create(
                    pipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
                    ps);
            }
            catch (Exception ex)
            {
                logger?.LogWarning(ex, "No se pudo crear Named Pipe con ACL personalizada en '{PipeName}'; usando ACL por defecto.", pipeName);
            }
        }

        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken token)
    {
        using var writer = new StreamWriter(pipe, LockSuiteClient.IpcEncoding, bufferSize: 4096, leaveOpen: true);
        var lineReader = new BoundedPipeLineReader(pipe, MaxRequestLineChars);

        try
        {
            while (!token.IsCancellationRequested && pipe.IsConnected)
            {
                string? line;
                using (var readCts = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    readCts.CancelAfter(ClientReadTimeout);
                    line = await lineReader.ReadLineAsync(readCts.Token).ConfigureAwait(false);
                }

                if (line == null) break;

                IpcRequest? request;
                try
                {
                    request = IpcRequest.Deserialize(line);
                }
                catch (JsonException)
                {
                    request = null;
                }

                IpcResponse response;
                if (request == null)
                {
                    response = IpcResponse.Fail("Petición IPC inválida");
                }
                else
                {
                    using var execCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    execCts.CancelAfter(RequestExecutionTimeout);
                    response = await ProcessRequestAsync(request, execCts.Token).ConfigureAwait(false);
                }

                string responseJson = IpcResponse.Serialize(response);
                using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                writeCts.CancelAfter(ClientWriteTimeout);
                await writer.WriteLineAsync(responseJson.AsMemory(), writeCts.Token).ConfigureAwait(false);
                await writer.FlushAsync(writeCts.Token).ConfigureAwait(false);
            }
        }
        catch (InvalidOperationException ex)
        {
            // Petición demasiado grande: responder error controlado (con timeout corto) y cerrar.
            try
            {
                using var errCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                errCts.CancelAfter(ClientWriteTimeout);
                string errJson = IpcResponse.Serialize(IpcResponse.Fail(ex.Message));
                await writer.WriteLineAsync(errJson.AsMemory(), errCts.Token).ConfigureAwait(false);
                await writer.FlushAsync(errCts.Token).ConfigureAwait(false);
            }
            catch { }
        }
        catch (OperationCanceledException)
        {
            // Servicio deteniendose o cliente inactivo: cierre normal.
        }
        catch (IOException)
        {
            // El cliente cerro la conexion a mitad de una operacion: normal.
        }
    }

    private sealed class BoundedPipeLineReader
    {
        private readonly Stream _stream;
        private readonly int _maxBytes;
        private readonly byte[] _buf = new byte[4096];
        private int _pos;
        private int _len;
        private bool _firstLine = true;

        public BoundedPipeLineReader(Stream stream, int maxBytes)
        {
            _stream = stream;
            _maxBytes = maxBytes;
        }

        public async Task<string?> ReadLineAsync(CancellationToken ct)
        {
            using var ms = new MemoryStream();
            while (true)
            {
                if (_pos < _len)
                {
                    int nl = Array.IndexOf(_buf, (byte)'\n', _pos, _len - _pos);
                    if (nl >= 0)
                    {
                        int chunkLen = nl - _pos;
                        if (ms.Length + chunkLen > _maxBytes)
                            throw new InvalidOperationException($"La petición IPC excede el límite máximo de {_maxBytes} bytes.");
                        if (chunkLen > 0) ms.Write(_buf, _pos, chunkLen);
                        _pos = nl + 1;
                        return DecodeLine(ms.GetBuffer(), (int)ms.Length);
                    }

                    int rem = _len - _pos;
                    if (ms.Length + rem > _maxBytes)
                        throw new InvalidOperationException($"La petición IPC excede el límite máximo de {_maxBytes} bytes.");
                    ms.Write(_buf, _pos, rem);
                    _pos = 0;
                    _len = 0;
                }

                int read = await _stream.ReadAsync(_buf.AsMemory(0, _buf.Length), ct);
                if (read <= 0)
                {
                    return ms.Length > 0 ? DecodeLine(ms.GetBuffer(), (int)ms.Length) : null;
                }
                _pos = 0;
                _len = read;
            }
        }

        private string DecodeLine(byte[] raw, int count)
        {
            int start = 0;
            if (_firstLine)
            {
                _firstLine = false;
                if (count >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
                    start = 3;
            }
            if (count > start && raw[count - 1] == (byte)'\r')
                count--;
            return LockSuiteClient.IpcEncoding.GetString(raw, start, count - start);
        }
    }

    internal async Task<IpcResponse> ProcessRequestAsync(IpcRequest request, CancellationToken ct)
    {
        if (string.Equals(request.Command, "StartCaptivePortal", StringComparison.Ordinal))
        {
            try
            {
                if (!TryStartCaptivePortal(request.Payload, out int opened, out var failure))
                {
                    return failure!;
                }

                await _captivePortal!.WaitForInitialProbeAsync(TimeSpan.FromMilliseconds(3500), ct).ConfigureAwait(false);
                return BuildStartCaptivePortalSuccessResponse(opened);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error al iniciar modo portal cautivo");
                return IpcResponse.Fail($"Error interno: {ex.Message}");
            }
        }

        if (string.Equals(request.Command, "CheckForUpdates", StringComparison.Ordinal))
        {
            try
            {
                if (_updateManager == null)
                {
                    return IpcResponse.Fail("El verificador de actualizaciones no está disponible.");
                }

                var status = await _updateManager.TriggerCheckNowAsync(applyIfAvailable: true).ConfigureAwait(false);
                return IpcResponse.Ok(JsonSerializer.Serialize(status));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error al procesar CheckForUpdates");
                return IpcResponse.Fail($"Error interno: {ex.Message}");
            }
        }

        if (string.Equals(request.Command, "SendFeedback", StringComparison.Ordinal))
        {
            try
            {
                if (_feedbackManager == null)
                {
                    return IpcResponse.Fail("El envío de reportes no está disponible en esta instancia.");
                }

                var dto = JsonSerializer.Deserialize<FeedbackRequestDto>(request.Payload ?? "{}");
                if (dto == null)
                {
                    return IpcResponse.Fail("Datos de reporte inválidos.");
                }

                var (ok, result, error) = await _feedbackManager.SendFeedbackAsync(dto, ct);
                if (!ok)
                {
                    return IpcResponse.Fail(error ?? "No se pudo enviar el reporte.");
                }

                return IpcResponse.Ok(result != null ? JsonSerializer.Serialize(result) : null);
            }
            catch (JsonException)
            {
                return IpcResponse.Fail("Formato de reporte inválido.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error al procesar SendFeedback");
                return IpcResponse.Fail($"Error interno: {ex.Message}");
            }
        }

        return ProcessRequest(request);
    }

    internal IpcResponse ProcessRequest(IpcRequest request)
    {
        try
        {
            switch (request.Command)
            {
                case "Ping":
                    return IpcResponse.Ok("Pong");

                case "GetStatus":
                    var status = new ServiceStatusDto
                    {
                        IsRunning = true,
                        IsWfpActive = _wfpManager.IsActive,
                        IsSimulationMode = _wfpManager.IsSimulationMode,
                        IsDnsListening = _dnsResolver.IsListening,
                        FailClosed = _configManager.CurrentConfig.FailClosed,
                        LearningMode = _configManager.CurrentConfig.LearningMode,
                        IsPasswordConfigured = _securityManager.IsPasswordSet(),
                        ActiveDynamicRulesCount = _wfpManager.ActiveDynamicRulesCount,
                        TotalQueries = _dnsResolver.TotalQueries,
                        AllowedQueries = _dnsResolver.AllowedQueries,
                        BlockedQueries = _dnsResolver.BlockedQueries,
                        WhitelistPatternsCount = _configManager.ActivePatternCount,
                        AllowLocalNetwork = _configManager.AllowLocalNetwork,
                        CaptivePortalActive = _captivePortal?.IsActive ?? false,
                        CaptivePortalRemainingSeconds = _captivePortal?.RemainingSeconds ?? 0,
                        IsSniProxyActive = _sniProxy?.IsListening ?? false,
                        SniInspectionEnabled = _configManager.SniInspectionEnabled,
                        SniAllowedConnections = _sniProxy?.AllowedConnections ?? 0,
                        SniBlockedConnections = _sniProxy?.BlockedConnections ?? 0,
                        IsNrptApplied = _dnsConfigurator?.IsNrptApplied ?? false,
                        CaptivePortalUrl = _captivePortal?.LastDetectedPortalUrl,
                        ServiceVersion = Program.Version,
                        UpdateStatus = _updateManager?.GetStatus()
                    };
                    return IpcResponse.Ok(JsonSerializer.Serialize(status));

                case "CheckForUpdates":
                    if (_updateManager == null)
                    {
                        return IpcResponse.Fail("El verificador de actualizaciones no está disponible.");
                    }
                    var updateDto = _updateManager.TriggerCheckNowAsync(applyIfAvailable: true).GetAwaiter().GetResult();
                    return IpcResponse.Ok(JsonSerializer.Serialize(updateDto));

                case "GetConfig":
                    return IpcResponse.Ok(_configManager.GetConfigJson());

                case "GetRecentBlocked":
                    var recent = _learningManager.GetRecent();
                    return IpcResponse.Ok(JsonSerializer.Serialize(recent));

                case "Authenticate":
                    var authDto = JsonSerializer.Deserialize<AuthRequestDto>(request.Payload ?? "{}");
                    if (authDto == null || string.IsNullOrEmpty(authDto.Password))
                    {
                        return IpcResponse.Fail("Contraseña no suministrada");
                    }
                    var authResult = _securityManager.Authenticate(authDto.Password, out string? sessionToken);
                    if (authResult == AuthResult.Success)
                    {
                        return IpcResponse.Ok(sessionToken);
                    }
                    else if (authResult == AuthResult.LockedOut)
                    {
                        return IpcResponse.Fail("Cuenta temporalmente bloqueada por límite de intentos fallidos");
                    }
                    else if (authResult == AuthResult.NotInitialized)
                    {
                        return IpcResponse.Fail("Contraseña maestra no inicializada");
                    }
                    return IpcResponse.Fail("Contraseña incorrecta");

                case "SetInitialPassword":
                    var initDto = JsonSerializer.Deserialize<AuthRequestDto>(request.Payload ?? "{}");
                    if (initDto == null || string.IsNullOrWhiteSpace(initDto.Password))
                    {
                        return IpcResponse.Fail("Contraseña inválida");
                    }
                    bool initSuccess = _securityManager.SetInitialPassword(initDto.Password);
                    return initSuccess
                        ? IpcResponse.Ok()
                        : IpcResponse.Fail("Ya existe una contraseña configurada o la contraseña es inválida");

                case "Logout":
                    if (!string.IsNullOrWhiteSpace(request.SessionToken))
                    {
                        _securityManager.RevokeSession(request.SessionToken);
                    }
                    return IpcResponse.Ok();

                case "ChangePassword":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    var changeDto = JsonSerializer.Deserialize<AuthRequestDto>(request.Payload ?? "{}");
                    if (changeDto == null || string.IsNullOrWhiteSpace(changeDto.Password) || string.IsNullOrWhiteSpace(changeDto.NewPassword))
                    {
                        return IpcResponse.Fail("Datos de cambio de contraseña inválidos");
                    }
                    bool changeSuccess = _securityManager.ChangePassword(changeDto.Password, changeDto.NewPassword);
                    return changeSuccess
                        ? IpcResponse.Ok()
                        : IpcResponse.Fail("Fallo al cambiar la contraseña");

                case "ClearRecentBlocked":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    _learningManager.Clear();
                    return IpcResponse.Ok();

                case "SaveConfig":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    if (string.IsNullOrWhiteSpace(request.Payload) ||
                        string.Equals(request.Payload.Trim(), "null", StringComparison.OrdinalIgnoreCase))
                    {
                        return IpcResponse.Fail("Configuración vacía o nula");
                    }
                    WhitelistConfig? newConfig;
                    try
                    {
                        newConfig = JsonSerializer.Deserialize<WhitelistConfig>(request.Payload);
                    }
                    catch (JsonException)
                    {
                        return IpcResponse.Fail("Formato de configuración JSON inválido");
                    }
                    if (newConfig == null)
                    {
                        return IpcResponse.Fail("Configuración inválida o nula");
                    }
                    newConfig.Packs ??= new();
                    foreach (var pack in newConfig.Packs)
                    {
                        if (pack is null) continue;
                        if (pack.Id is not null && Presets.Find(pack.Id) is not null) continue;
                        foreach (var d in pack.Domains ?? new System.Collections.Generic.List<string>())
                        {
                            if (!DomainMatcher.IsValidPattern(d))
                            {
                                return IpcResponse.Fail($"Patrón inválido o peligroso en paquete '{pack.Name}': '{d}'");
                            }
                        }
                    }
                    _configManager.UpdateConfig(newConfig);
                    return IpcResponse.Ok();

                case "TogglePack":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    var toggleDto = JsonSerializer.Deserialize<TogglePackDto>(request.Payload ?? "{}");
                    if (toggleDto == null) return IpcResponse.Fail("Datos inválidos");
                    _configManager.TogglePack(toggleDto.PackName, toggleDto.Enabled);
                    return IpcResponse.Ok();

                case "AddDomain":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    var addDto = JsonSerializer.Deserialize<AddDomainDto>(request.Payload ?? "{}");
                    if (addDto == null || string.IsNullOrWhiteSpace(addDto.Domain))
                    {
                        return IpcResponse.Fail("Dominio inválido");
                    }
                    bool added = _configManager.AddDomain(addDto.Domain, addDto.PackName, out string? addErr);
                    return added ? IpcResponse.Ok() : IpcResponse.Fail(addErr ?? "No se pudo agregar el dominio");

                case "AddBlockedDomain":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    var addBlockDto = JsonSerializer.Deserialize<AddDomainDto>(request.Payload ?? "{}");
                    if (addBlockDto == null || string.IsNullOrWhiteSpace(addBlockDto.Domain))
                    {
                        return IpcResponse.Fail("Dominio inválido");
                    }
                    bool addedBlock = _configManager.AddBlockedDomain(addBlockDto.Domain, out string? blockErr);
                    return addedBlock ? IpcResponse.Ok() : IpcResponse.Fail(blockErr ?? "No se pudo agregar el dominio bloqueado");

                case "RemoveDomain":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    var domain = request.Payload?.Trim();
                    if (string.IsNullOrWhiteSpace(domain)) return IpcResponse.Fail("Dominio inválido");
                    bool removed = _configManager.RemoveDomain(domain);
                    return removed ? IpcResponse.Ok() : IpcResponse.Fail("Dominio no encontrado");

                case "TestWfp":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    return IpcResponse.Ok(_wfpManager.RunHealthCheck());

                case "SetSniInspection":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    if (!bool.TryParse(request.Payload, out bool sniEnabled))
                        return IpcResponse.Fail("Valor invalido para inspección SNI");
                    _configManager.SetSniInspectionEnabled(sniEnabled);
                    return IpcResponse.Ok();

                case "SetLearningMode":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    if (!bool.TryParse(request.Payload, out bool learningEnabled))
                        return IpcResponse.Fail("Valor invalido para modo aprendizaje");
                    _configManager.SetLearningMode(learningEnabled);
                    return IpcResponse.Ok();

                case "GetTrialStatus":
                    if (_trialManager == null) return IpcResponse.Fail("Modo de prueba no disponible");
                    return IpcResponse.Ok(JsonSerializer.Serialize(_trialManager.GetStatus()));

                case "DecideTrial":
                    if (_trialManager == null) return IpcResponse.Fail("Modo de prueba no disponible");
                    var decideDto = JsonSerializer.Deserialize<TrialDecisionDto>(request.Payload ?? "{}");
                    if (decideDto == null) return IpcResponse.Fail("Datos inválidos");
                    if (decideDto.Keep)
                    {
                        // Conservar es la acción protectora: siempre permitida (salvo si ya se está desinstalando).
                        return _trialManager.Decide(true, isAuthorized: true, out string? keepErr)
                            ? IpcResponse.Ok()
                            : IpcResponse.Fail(keepErr ?? "No se pudo conservar LockSuite.");
                    }
                    // Quitar: si la prueba se configuró con "pedir contraseña del tutor", exigir sesión válida.
                    bool hasAuth = RequireAuth(request);
                    if (_trialManager.RequiresTutorToRemove && !hasAuth)
                        return IpcResponse.Fail("Se requiere la contraseña del tutor para quitar LockSuite");

                    bool success = _trialManager.Decide(false, isAuthorized: hasAuth, out string? decideErr);
                    if (!success)
                        return IpcResponse.Fail(decideErr ?? "No se puede quitar LockSuite antes de que venza el período de prueba a menos que se cuente con autorización del tutor.");

                    return IpcResponse.Ok();

                case "SetTrial":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    if (_trialManager == null) return IpcResponse.Fail("Modo de prueba no disponible");
                    var setDto = JsonSerializer.Deserialize<SetTrialDto>(request.Payload ?? "{}");
                    if (setDto == null || setDto.DurationMinutes < 1) return IpcResponse.Fail("Datos inválidos");
                    var endAction = string.Equals(setDto.EndAction, "autoremove", StringComparison.OrdinalIgnoreCase)
                        ? TrialEndAction.AutoRemove
                        : TrialEndAction.Prompt;
                    _trialManager.StartTrial(setDto.DurationMinutes, endAction, setDto.RequireTutorToRemove);
                    return IpcResponse.Ok();

                case "SetAllowLocalNetwork":
                    if (!RequireAuth(request)) return IpcResponse.Fail("No autorizado");
                    if (!bool.TryParse(request.Payload, out bool allowLocal))
                        return IpcResponse.Fail("Valor invalido");
                    _configManager.SetAllowLocalNetwork(allowLocal);
                    return IpcResponse.Ok();

                case "SetBrowserExtension":
                    return HandleSetBrowserExtension(request.Payload);

                case "StartCaptivePortal":
                    if (!TryStartCaptivePortal(request.Payload, out int opened, out var failure))
                    {
                        return failure!;
                    }
                    return BuildStartCaptivePortalSuccessResponse(opened);

                case "EndCaptivePortal":
                    _captivePortal?.End();
                    return IpcResponse.Ok();

                default:
                    return IpcResponse.Fail($"Comando desconocido: '{request.Command}'");
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error al procesar comando IPC: {Command}", request.Command);
            return IpcResponse.Fail($"Error interno: {ex.Message}");
        }
    }

    private IpcResponse HandleSetBrowserExtension(string? payload)
    {
        SetBrowserExtensionDto? dto;
        try
        {
            dto = JsonSerializer.Deserialize<SetBrowserExtensionDto>(payload ?? "{}");
        }
        catch (JsonException)
        {
            return IpcResponse.Fail("Formato de datos inválido para extensión.");
        }

        if (dto == null || string.IsNullOrWhiteSpace(dto.Id))
        {
            return IpcResponse.Fail("ID de extensión inválido.");
        }

        var def = ExtensionsCatalog.Find(dto.Id);
        if (def == null)
        {
            return IpcResponse.Fail($"Extensión no permitida por el catálogo de LockSuite: '{dto.Id}'.");
        }

        if (!_configManager.SetExtensionEnabled(def.Id, dto.Enabled, out string? setErr))
        {
            return IpcResponse.Fail(setErr ?? "No se pudo actualizar la extensión.");
        }

        var enabledList = _configManager.GetEnabledExtensions().ToList();
        var syncResult = _extensionPolicyManager?.SyncPolicies(enabledList);

        var res = new SetBrowserExtensionResultDto
        {
            Id = def.Id,
            Enabled = dto.Enabled,
            Warning = syncResult?.Warning,
            EnabledExtensions = enabledList
        };
        return IpcResponse.Ok(JsonSerializer.Serialize(res));
    }

    private bool TryStartCaptivePortal(string? payload, out int opened, out IpcResponse? failureResponse)
    {
        opened = 0;
        failureResponse = null;

        if (_captivePortal == null)
        {
            failureResponse = IpcResponse.Fail("Modo portal cautivo no disponible");
            return false;
        }

        int minutes = int.TryParse(payload, out int m) ? m : LockSuite.Service.CaptivePortal.CaptivePortalManager.DefaultMinutes;
        opened = _captivePortal.Start(minutes);
        if (opened <= 0)
        {
            failureResponse = IpcResponse.Fail("No se encontró una red local (¿el equipo está conectado a la Wi-Fi?).");
            return false;
        }

        return true;
    }

    private IpcResponse BuildStartCaptivePortalSuccessResponse(int opened)
    {
        var result = new StartCaptivePortalResultDto
        {
            OpenedCount = opened,
            PortalUrl = _captivePortal!.LastDetectedPortalUrl,
            Outcome = _captivePortal.LastProbeOutcome.ToString()
        };
        return IpcResponse.Ok(JsonSerializer.Serialize(result));
    }

    private bool RequireAuth(IpcRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.SessionToken)) return false;
        return _securityManager.ValidateSession(request.SessionToken);
    }

    public void Dispose()
    {
        lock (_lifecycleLock)
        {
            if (_disposed) return;
            _disposed = true;
        }
        StopInternal(disposeCts: true);
    }
}
