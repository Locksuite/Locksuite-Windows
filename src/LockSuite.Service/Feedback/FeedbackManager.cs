using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Core;
using LockSuite.Service.CaptivePortal;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Learning;
using LockSuite.Service.Network;
using LockSuite.Service.Proxy;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Feedback;

/// <summary>
/// Envía reportes de error y feedback con captura y diagnóstico desde el servicio (<c>SYSTEM</c>)
/// hacia el Worker privado de LockSuite sin abrir el dominio en la lista blanca del usuario.
/// </summary>
public sealed class FeedbackManager : IDisposable
{
    public const string FeedbackHost = "locksuite-feedback.israel-chueke.workers.dev";
    private const string FeedbackEndpoint = "https://" + FeedbackHost + "/feedback";
    private const string FeedbackTokenHeader = "X-LockSuite-Feedback-Token";
    private const string FeedbackTokenValue = "4de995061b247adbec76160267e070750b4232e34e6e5780";

    private const int MaxMessageChars = 4000;
    private const int MaxContactChars = 200;
    private const int MaxScreenshotBase64Chars = 230_000;
    private const int MaxClientDiagnosticsChars = 32_000;
    private const int MaxTotalDiagnosticsChars = 120_000;
    private const int MaxLogTailChars = 5_000;
    private const int MaxLogTailLines = 40;

    private readonly ILogger<FeedbackManager> _logger;
    private readonly ConfigManager _configManager;
    private readonly IWfpManager _wfpManager;
    private readonly DnsResolver _dnsResolver;
    private readonly LearningManager _learningManager;
    private readonly DnsConfigurator? _dnsConfigurator;
    private readonly SniProxy? _sniProxy;
    private readonly CaptivePortalManager? _captivePortal;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly object _rateLock = new();
    private readonly Queue<DateTimeOffset> _recentAttempts = new();
    private DateTimeOffset _lastAttemptUtc = DateTimeOffset.MinValue;
    private bool _disposed;

    internal string? LogsDirectoryOverride { get; set; }
    internal Func<DateTimeOffset> UtcNowProvider { get; set; } = () => DateTimeOffset.UtcNow;
    internal TimeSpan MinSendInterval { get; set; } = TimeSpan.FromSeconds(15);
    internal int MaxReportsPerHour { get; set; } = 10;

    public FeedbackManager(
        ILogger<FeedbackManager> logger,
        ConfigManager configManager,
        IWfpManager wfpManager,
        DnsResolver dnsResolver,
        LearningManager learningManager,
        DnsConfigurator? dnsConfigurator = null,
        SniProxy? sniProxy = null,
        CaptivePortalManager? captivePortal = null,
        HttpClient? httpClient = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _configManager = configManager ?? throw new ArgumentNullException(nameof(configManager));
        _wfpManager = wfpManager ?? throw new ArgumentNullException(nameof(wfpManager));
        _dnsResolver = dnsResolver ?? throw new ArgumentNullException(nameof(dnsResolver));
        _learningManager = learningManager ?? throw new ArgumentNullException(nameof(learningManager));
        _dnsConfigurator = dnsConfigurator;
        _sniProxy = sniProxy;
        _captivePortal = captivePortal;

        if (httpClient != null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                ConnectCallback = ConnectWithFilterAsync
            };
            _httpClient = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(20)
            };
            _ownsHttpClient = true;
        }

        if (_httpClient.DefaultRequestHeaders.UserAgent.Count == 0)
        {
            _httpClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("LockSuite-Feedback", Program.Version));
        }
    }

    internal static bool IsAllowedFeedbackHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        string clean = host.Trim().TrimEnd('.').ToLowerInvariant();
        return string.Equals(clean, FeedbackHost, StringComparison.Ordinal);
    }

    private ValueTask<Stream> ConnectWithFilterAsync(SocketsHttpConnectionContext context, CancellationToken ct)
        => UpstreamHttpConnector.ConnectAsync(context, IsAllowedFeedbackHost, _dnsResolver, "feedback", ct);

    public async Task<(bool Success, FeedbackResultDto? Result, string? Error)> SendFeedbackAsync(
        FeedbackRequestDto request,
        CancellationToken cancellationToken)
    {
        if (_disposed)
        {
            return (false, null, "El servicio de reportes se está deteniendo.");
        }
        if (request == null)
        {
            return (false, null, "El reporte está vacío.");
        }

        string message = (request.Message ?? string.Empty).Trim();
        if (message.Length == 0)
        {
            return (false, null, "Escribí una breve descripción del problema antes de enviar.");
        }
        if (message.Length > MaxMessageChars)
        {
            message = message[..MaxMessageChars];
        }

        string contact = SanitizeSingleLine(request.Contact, MaxContactChars);
        if (!TryNormalizeScreenshot(request.ScreenshotBase64, out string? cleanScreenshot, out string? screenshotError))
        {
            return (false, null, screenshotError);
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        CancellationToken ct = linkedCts.Token;

        if (!await _sendLock.WaitAsync(0, ct))
        {
            return (false, null, "Ya hay un reporte enviándose. Esperá unos segundos.");
        }

        try
        {
            if (!TryReserveRateLimitSlot(out string? rateLimitError))
            {
                return (false, null, rateLimitError);
            }

            string diagnostics = BuildDiagnostics(request);
            string osVersion = SanitizeSingleLine(request.OsVersion, 120);
            if (string.IsNullOrEmpty(osVersion))
            {
                osVersion = Environment.OSVersion.VersionString;
            }

            string appVersion = Program.Version;
            if (!string.IsNullOrWhiteSpace(request.AppVersion))
            {
                string uiVer = SanitizeSingleLine(request.AppVersion, 24);
                if (!string.IsNullOrEmpty(uiVer) && !string.Equals(uiVer, appVersion, StringComparison.OrdinalIgnoreCase))
                {
                    appVersion = $"{appVersion} (UI {uiVer})";
                }
            }

            var workerPayload = new
            {
                appVersion = SanitizeSingleLine(appVersion, 32),
                osVersion,
                timestampUtc = UtcNowProvider().ToString("O"),
                contact = string.IsNullOrEmpty(contact) ? "No indicado" : contact,
                message,
                screenshotBase64 = cleanScreenshot,
                diagnostics
            };

            string json = JsonSerializer.Serialize(workerPayload);
            using var httpReq = new HttpRequestMessage(HttpMethod.Post, FeedbackEndpoint)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
            httpReq.Headers.TryAddWithoutValidation(FeedbackTokenHeader, FeedbackTokenValue);

            using var response = await _httpClient.SendAsync(httpReq, ct);
            string respText = await response.Content.ReadAsStringAsync(ct);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("El servidor de feedback respondió HTTP {StatusCode}: {Body}",
                    (int)response.StatusCode, Truncate(respText, 300));
                return (false, null, $"No se pudo entregar el reporte (HTTP {(int)response.StatusCode}). Podés guardar el .zip local como respaldo.");
            }

            string? id = null;
            if (!string.IsNullOrWhiteSpace(respText))
            {
                try
                {
                    using var doc = JsonDocument.Parse(respText);
                    if (doc.RootElement.TryGetProperty("ok", out var okElem) && okElem.ValueKind == JsonValueKind.False)
                    {
                        string? errMsg = doc.RootElement.TryGetProperty("error", out var eProp) ? eProp.GetString() : null;
                        return (false, null, errMsg ?? "El servidor rechazó el reporte.");
                    }
                    if (doc.RootElement.TryGetProperty("id", out var idElem) && idElem.ValueKind == JsonValueKind.String)
                    {
                        id = idElem.GetString();
                    }
                }
                catch
                {
                    // Si respondió 200 sin JSON estricto, igualmente se considera enviado.
                }
            }

            _logger.LogInformation("Reporte de feedback enviado correctamente (Id={Id}, ConCaptura={HasScreenshot})",
                id ?? "-", cleanScreenshot != null);
            return (true, new FeedbackResultDto { Id = id }, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return (false, null, "Se agotó el tiempo de espera al enviar el reporte.");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error al enviar feedback hacia {Host}", FeedbackHost);
            return (false, null, "No se pudo conectar con el servidor de reportes (verificá tu conexión a internet o guardá el .zip local).");
        }
        finally
        {
            _sendLock.Release();
        }
    }

    private bool TryReserveRateLimitSlot(out string? error)
    {
        DateTimeOffset now = UtcNowProvider();
        lock (_rateLock)
        {
            if (_lastAttemptUtc != DateTimeOffset.MinValue && (now - _lastAttemptUtc) < MinSendInterval)
            {
                int waitSec = Math.Max(1, (int)Math.Ceiling((MinSendInterval - (now - _lastAttemptUtc)).TotalSeconds));
                error = $"Esperá {waitSec} s antes de enviar otro reporte.";
                return false;
            }

            DateTimeOffset cutoff = now - TimeSpan.FromHours(1);
            while (_recentAttempts.Count > 0 && _recentAttempts.Peek() < cutoff)
            {
                _recentAttempts.Dequeue();
            }

            if (_recentAttempts.Count >= MaxReportsPerHour)
            {
                error = "Se alcanzó el límite temporal de reportes por hora desde este equipo.";
                return false;
            }

            _lastAttemptUtc = now;
            _recentAttempts.Enqueue(now);
            error = null;
            return true;
        }
    }

    internal static bool TryNormalizeScreenshot(string? raw, out string? normalizedBase64, out string? error)
    {
        normalizedBase64 = null;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        string clean = raw.Trim();
        int commaIdx = clean.IndexOf(',');
        if (clean.StartsWith("data:image/", StringComparison.OrdinalIgnoreCase) && commaIdx >= 0)
        {
            clean = clean[(commaIdx + 1)..].Trim();
        }

        if (clean.Length == 0)
        {
            return true;
        }

        if (clean.Length > MaxScreenshotBase64Chars)
        {
            error = "La captura es demasiado pesada para enviarla por el canal del servicio.";
            return false;
        }

        if (!clean.StartsWith("iVBOR", StringComparison.Ordinal) &&
            !clean.StartsWith("/9j/", StringComparison.Ordinal))
        {
            error = "Formato de captura inválido (se requiere PNG o JPEG).";
            return false;
        }

        try
        {
            byte[] decoded = Convert.FromBase64String(clean);
            if (decoded.Length < 8)
            {
                error = "La captura está vacía o dañada.";
                return false;
            }
        }
        catch (FormatException)
        {
            error = "La captura tiene una codificación base64 inválida.";
            return false;
        }

        normalizedBase64 = clean;
        return true;
    }

    internal string BuildDiagnostics(FeedbackRequestDto request)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== LockSuite Diagnóstico ===");
        sb.AppendLine($"Fecha local: {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine($"Fecha UTC: {UtcNowProvider():yyyy-MM-dd HH:mm:ss} UTC");
        sb.AppendLine($"Versión servicio: {Program.Version}");
        sb.AppendLine($"SO: {Environment.OSVersion.VersionString}");

        if (!string.IsNullOrWhiteSpace(request.ClientDiagnostics))
        {
            sb.AppendLine();
            sb.AppendLine("--- Diagnóstico de la interfaz (UI) ---");
            sb.AppendLine(Truncate(request.ClientDiagnostics.Trim(), MaxClientDiagnosticsChars));
        }

        if (!request.IncludeServiceDiagnostics)
        {
            return Truncate(sb.ToString(), MaxTotalDiagnosticsChars);
        }

        var cfg = _configManager.CurrentConfig;
        sb.AppendLine();
        sb.AppendLine("--- Estado del servicio ---");
        sb.AppendLine($"WFP activo: {_wfpManager.IsActive} | Simulación: {_wfpManager.IsSimulationMode} | Reglas dinámicas: {_wfpManager.ActiveDynamicRulesCount}");
        sb.AppendLine($"DNS escuchando (127.0.0.1:53): {_dnsResolver.IsListening} | NRPT aplicado: {_dnsConfigurator?.IsNrptApplied ?? false}");
        sb.AppendLine($"Consultas DNS: Total={_dnsResolver.TotalQueries}, Permitidas={_dnsResolver.AllowedQueries}, Bloqueadas={_dnsResolver.BlockedQueries}");
        sb.AppendLine($"SNI Proxy: Habilitado={cfg.SniInspectionEnabled}, Activo={_sniProxy?.IsListening ?? false}, Permitidas={_sniProxy?.AllowedConnections ?? 0}, Bloqueadas={_sniProxy?.BlockedConnections ?? 0}");
        sb.AppendLine($"Políticas: FailClosed={cfg.FailClosed}, LearningMode={cfg.LearningMode}, AllowLocalNetwork={cfg.AllowLocalNetwork}");
        sb.AppendLine($"Portal Cautivo: Activo={_captivePortal?.IsActive ?? false}, ÚltimaURL={_captivePortal?.LastDetectedPortalUrl ?? "-"}");
        sb.AppendLine($"Patrones activos: Permitidos={_configManager.ActivePatternCount}, Bloqueos={_configManager.ActiveBlockPatternCount}");

        var enabledPresetIds = (cfg.Packs ?? new List<DomainPack>())
            .Where(p => p != null && p.Enabled && !string.IsNullOrWhiteSpace(p.Id))
            .Select(p => p.Id!)
            .ToList();
        var customPacks = (cfg.Packs ?? new List<DomainPack>())
            .Where(p => p != null && p.Enabled && string.IsNullOrWhiteSpace(p.Id))
            .ToList();
        sb.AppendLine($"Presets activos ({enabledPresetIds.Count}): {string.Join(", ", enabledPresetIds)}");
        sb.AppendLine($"Paquetes personalizados activos: {customPacks.Count} (patrones: {customPacks.Sum(p => p.Domains?.Count ?? 0)})");

        var recentBlocked = _learningManager.GetRecent(25);
        sb.AppendLine();
        sb.AppendLine($"--- Últimos dominios bloqueados ({recentBlocked.Count}) ---");
        if (recentBlocked.Count == 0)
        {
            sb.AppendLine("(Ninguno registrado)");
        }
        else
        {
            foreach (var ev in recentBlocked)
            {
                sb.AppendLine($"{ev.Timestamp:yyyy-MM-dd HH:mm:ss}Z | x{ev.Count} | {ev.Domain}");
            }
        }

        string logsDir = !string.IsNullOrWhiteSpace(LogsDirectoryOverride)
            ? LogsDirectoryOverride!
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LockSuite", "logs");

        AppendLogTail(sb, logsDir, "cli.log");
        AppendLogTail(sb, logsDir, "install.log");

        return Truncate(sb.ToString(), MaxTotalDiagnosticsChars);
    }

    private static void AppendLogTail(StringBuilder sb, string logsDir, string fileName)
    {
        try
        {
            string path = Path.Combine(logsDir, fileName);
            if (!File.Exists(path)) return;

            var lines = ReadLastLinesSafe(path, MaxLogTailLines);
            if (lines.Count == 0) return;

            sb.AppendLine();
            sb.AppendLine($"--- Últimas líneas de {fileName} ---");
            string joined = string.Join(Environment.NewLine, lines);
            sb.AppendLine(Truncate(joined, MaxLogTailChars));
        }
        catch
        {
            // Best-effort: nunca fallar el reporte si un log está bloqueado o inaccesible.
        }
    }

    private static List<string> ReadLastLinesSafe(string path, int maxLines)
    {
        var queue = new Queue<string>(maxLines);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            if (queue.Count == maxLines)
            {
                queue.Dequeue();
            }
            queue.Enqueue(line);
        }
        return queue.ToList();
    }

    private static string SanitizeSingleLine(string? value, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        string cleaned = value.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ').Trim();
        return cleaned.Length > maxLen ? cleaned[..maxLen] : cleaned;
    }

    private static string Truncate(string value, int maxLen)
    {
        if (string.IsNullOrEmpty(value) || value.Length <= maxLen) return value;
        return value[..maxLen] + Environment.NewLine + "...(truncado)";
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _disposeCts.Cancel();
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
        _sendLock.Dispose();
        _disposeCts.Dispose();
    }
}
