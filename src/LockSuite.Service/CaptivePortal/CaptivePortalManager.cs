using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Core;
using LockSuite.Service.Dns;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.CaptivePortal;

/// <summary>
/// "Modo portal cautivo / Wi-Fi de hotel o calle" (caso 2.2).
///
/// Problema: en una red con portal cautivo (hotel, café, aeropuerto, Telecentro WiFi calle) la
/// página para autenticarse o aceptar términos vive en el router/gateway local o en IPs públicas
/// del ISP (y con frecuencia DHCP entrega DNS públicos). Con el filtro default-deny + DNS forzado
/// a 127.0.0.1, esa página nunca aparece y el equipo queda sin conexión.
///
/// Solución (conservadora, pensada para mantener el equipo kosher):
///   - NO se apaga el filtro. El bloqueo default-deny sigue activo todo el tiempo.
///   - Por una ventana corta (el tutor elige, máx. 15 min):
///     1. Se abren las IPs locales de gateway/DNS (direcciones privadas/CGNAT).
///     2. Si la red entregó DNS públicos por DHCP, se abre SOLO el puerto 53 (UDP/TCP) hacia esos
///        servidores DNS.
///     3. Se suspende NRPT durante la ventana para resolver con el DNS de la red.
///     4. El servicio sondea http://www.msftconnecttest.com/connecttest.txt (y ncsi.txt), abre el
///        puerto 80 para detección NCSI de Windows y sigue la cadena de redirección del portal para
///        habilitar únicamente puertos 80/443 en los hosts reales del portal cautivo (sin abrir internet).
///   - Al vencer o terminar, todas las reglas temporales se revocan y NRPT se vuelve a aplicar sola.
///   - Accesible para el usuario sin contraseña de tutor, manteniendo bloqueo estricto de destinos
///     no-portal (buscador de Google, Gemini, MSN, Bing, YouTube, redes sociales).
/// </summary>
public sealed class CaptivePortalManager : IDisposable
{
    private const byte ProtoTcp = 6;
    private const byte ProtoUdp = 17;
    private const string NcsiConnectTestUrl = "http://www.msftconnecttest.com/connecttest.txt";
    private const string NcsiRedirectUrl = "http://www.msftconnecttest.com/redirect";
    private const string NcsiRootRedirectUrl = "http://msftconnecttest.com/redirect";
    private const string NcsiLegacyUrl = "http://www.msftncsi.com/ncsi.txt";
    private static readonly string[] NcsiProbeHosts =
    {
        "www.msftconnecttest.com",
        "msftconnecttest.com",
        "www.msftncsi.com",
        "msftncsi.com"
    };
    private static readonly string[] DisallowedPortalConsumerDomains =
    {
        "go.microsoft.com",
        "aka.ms",
        "msn.com",
        "bing.com",
        "live.com",
        "outlook.com",
        "office.com",
        "www.microsoft.com",
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "facebook.com",
        "fb.com",
        "fbcdn.net",
        "instagram.com",
        "tiktok.com",
        "twitter.com",
        "x.com",
        "reddit.com",
        "whatsapp.com",
        "whatsapp.net",
        "telegram.org",
        "t.me"
    };
    private const int MaxHtmlProbeBytes = 64 * 1024;
    private const int MaxReferencedHosts = 32;

    private static readonly Regex MetaTagRegex = new(
        @"<\s*meta\b[^>]*>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex MetaRefreshHttpEquivRegex = new(
        @"\bhttp-equiv\s*=\s*[""']?\s*refresh\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex MetaRefreshUrlRegex = new(
        @"\bcontent\s*=\s*[""'][^""']*?\burl\s*=\s*[""']?([^""'\s>;]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex JsLocationRegex = new(
        @"(?:(?:window|top|self)\.)?location(?:\.href)?\s*=\s*[""']([^""']+)[""']|location\.(?:replace|assign)\(\s*[""']([^""']+)[""']\s*\)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex FormActionRegex = new(
        @"<\s*form\b[^>]*\baction\s*=\s*[""']([^""']+)[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex ReferencedUrlRegex = new(
        @"\b(?:src|href|action)\s*=\s*[""']([^""']+)[""']|(https?://[^\s""'<>\\)]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private readonly ILogger<CaptivePortalManager> _logger;
    private readonly IWfpManager _wfp;
    private readonly DnsConfigurator _dns;
    private readonly Func<bool>? _isDnsListening;
    private readonly Func<IReadOnlyList<IPAddress>>? _localAddressProvider;
    private readonly Func<IReadOnlyList<IPAddress>>? _publicDnsProvider;
    private readonly Func<string, bool>? _isHostAllowed;
    private readonly Func<string, bool>? _isHostHardBlocked;
    private readonly object _lock = new();
    private readonly List<ulong> _openedFilterIds = new();

    private Timer? _timer;
    private CancellationTokenSource? _probeCts;
    private Task? _initialProbeTask;
    private DateTimeOffset _endsAtUtc;
    private bool _active;
    private bool _disposed;
    private string? _lastDetectedPortalUrl;
    private PortalProbeOutcome _lastProbeOutcome = PortalProbeOutcome.NoRedirect;

    public event Action? Ended;

    public const int MaxMinutes = 15;
    public const int DefaultMinutes = 5;

    public string? LastDetectedPortalUrl { get { lock (_lock) { return _lastDetectedPortalUrl; } } }
    internal PortalProbeOutcome LastProbeOutcome { get { lock (_lock) { return _lastProbeOutcome; } } }

    public CaptivePortalManager(
        ILogger<CaptivePortalManager> logger,
        IWfpManager wfp,
        DnsConfigurator dns,
        Func<bool>? isDnsListening = null,
        Func<IReadOnlyList<IPAddress>>? localAddressProvider = null,
        Func<string, bool>? isHostAllowed = null,
        Func<string, bool>? isHostHardBlocked = null,
        Func<IReadOnlyList<IPAddress>>? publicDnsProvider = null)
    {
        _logger = logger;
        _wfp = wfp;
        _dns = dns;
        _isDnsListening = isDnsListening;
        _localAddressProvider = localAddressProvider;
        _isHostAllowed = isHostAllowed;
        _isHostHardBlocked = isHostHardBlocked;
        _publicDnsProvider = publicDnsProvider;
    }

    public bool IsActive { get { lock (_lock) { return _active && DateTimeOffset.UtcNow < _endsAtUtc; } } }

    public int RemainingSeconds
    {
        get
        {
            lock (_lock)
            {
                if (!_active) return 0;
                var s = (_endsAtUtc - DateTimeOffset.UtcNow).TotalSeconds;
                return s > 0 ? (int)Math.Round(s) : 0;
            }
        }
    }

    /// <summary>
    /// Abre la ventana de portal cautivo por <paramref name="minutes"/> minutos (1..MaxMinutes).
    /// Devuelve la cantidad de direcciones abiertas (0 = no se encontró red conectada).
    /// </summary>
    public int Start(int minutes)
    {
        if (minutes < 1) minutes = DefaultMinutes;
        if (minutes > MaxMinutes) minutes = MaxMinutes;
        var window = TimeSpan.FromMinutes(minutes);

        var locals = _localAddressProvider is not null
            ? _localAddressProvider()
            : GetLocalGatewayAndDnsAddresses();

        var publicDns = _publicDnsProvider is not null
            ? _publicDnsProvider()
            : (_localAddressProvider is null ? GetPublicDnsAddresses() : Array.Empty<IPAddress>());

        if ((locals is null || locals.Count == 0) && publicDns.Count == 0)
        {
            _logger.LogWarning("Modo portal cautivo no activado: no se encontraron direcciones de gateway ni DNS.");
            return 0;
        }

        int openedCount = 0;
        CancellationToken probeToken;

        lock (_lock)
        {
            if (_disposed) return 0;

            CancelProbeLocked();

            // Limpiar reglas previas de una ventana anterior antes de abrir las nuevas.
            if (_openedFilterIds.Count > 0)
            {
                _wfp.RemoveDynamicRules(_openedFilterIds);
                _openedFilterIds.Clear();
            }

            // 1. Abrir (o refrescar) las IP locales (gateway / DNS privados o CGNAT).
            if (locals != null)
            {
                foreach (var ip in locals)
                {
                    ulong id = _wfp.AllowIpTemporary(ip, window);
                    if (id != 0)
                    {
                        _openedFilterIds.Add(id);
                        openedCount++;
                    }
                }
            }

            // 2. Si la red entregó DNS públicos por DHCP (ej. Telecentro WiFi), abrir SOLO puerto 53 (UDP/TCP).
            foreach (var dnsIp in publicDns)
            {
                ulong udpId = _wfp.AllowIpPortTemporary(dnsIp, 53, ProtoUdp, window);
                ulong tcpId = _wfp.AllowIpPortTemporary(dnsIp, 53, ProtoTcp, window);
                if (udpId != 0) _openedFilterIds.Add(udpId);
                if (tcpId != 0) _openedFilterIds.Add(tcpId);
                if (udpId != 0 || tcpId != 0) openedCount++;
            }

            // 3. Suspender la redirección NRPT para que el nombre del portal resuelva con el DNS de la red.
            _dns.RemoveNrptRedirect();
            _dns.FlushDnsCache();

            _endsAtUtc = DateTimeOffset.UtcNow.Add(window);
            _active = true;
            _lastDetectedPortalUrl = null;
            _lastProbeOutcome = PortalProbeOutcome.NoRedirect;

            _timer?.Dispose();
            _timer = new Timer(_ => End(), null, window, Timeout.InfiniteTimeSpan);

            _probeCts = new CancellationTokenSource();
            probeToken = _probeCts.Token;

            _logger.LogWarning(
                "Modo portal cautivo ACTIVADO por {Min} min. Gateways/DNS abiertos: {Count} (locales={Local}, DNS públicos={PublicDns}).",
                minutes, openedCount, locals?.Count ?? 0, publicDns.Count);

            if (_localAddressProvider is null)
            {
                _initialProbeTask = Task.Run(() => DiscoverAndAllowPortalHostsAsync(probeToken), probeToken);
            }
            else
            {
                _initialProbeTask = null;
            }
        }

        return openedCount;
    }

    public async Task WaitForInitialProbeAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        Task? probeTask;
        lock (_lock)
        {
            probeTask = _initialProbeTask;
        }
        if (probeTask == null || probeTask.IsCompleted) return;

        try
        {
            await Task.WhenAny(probeTask, Task.Delay(timeout, ct));
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>Cierra la ventana antes de tiempo y restaura la redirección NRPT.</summary>
    public void End()
    {
        bool wasActive;
        lock (_lock)
        {
            if (!_active) return;
            wasActive = true;
            _active = false;
            _lastDetectedPortalUrl = null;
            _lastProbeOutcome = PortalProbeOutcome.NoRedirect;
            _initialProbeTask = null;
            CancelProbeLocked();
            _timer?.Dispose();
            _timer = null;

            if (_openedFilterIds.Count > 0)
            {
                _wfp.RemoveDynamicRules(_openedFilterIds);
                _openedFilterIds.Clear();
            }

            // Reaplicar NRPT solo si el DNS local sigue escuchando.
            if (_isDnsListening?.Invoke() ?? true)
            {
                _dns.ApplyNrptRedirect();
            }
            _dns.FlushDnsCache();
            _logger.LogWarning("Modo portal cautivo finalizado. Redirección DNS restaurada.");
        }

        if (wasActive)
        {
            try { Ended?.Invoke(); } catch { /* best-effort */ }
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _disposed = true;
            _active = false;
            _lastDetectedPortalUrl = null;
            _lastProbeOutcome = PortalProbeOutcome.NoRedirect;
            _initialProbeTask = null;
            CancelProbeLocked();
            _timer?.Dispose();
            _timer = null;

            if (_openedFilterIds.Count > 0)
            {
                try
                {
                    _wfp.RemoveDynamicRules(_openedFilterIds);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Error al revocar reglas dinámicas del portal cautivo en Dispose.");
                }
                _openedFilterIds.Clear();
            }
        }
    }

    private void CancelProbeLocked()
    {
        try { _probeCts?.Cancel(); } catch { }
        try { _probeCts?.Dispose(); } catch { }
        _probeCts = null;
    }

    private async Task DiscoverAndAllowPortalHostsAsync(CancellationToken ct)
    {
        try
        {
            // A. Permitir puerto 80 hacia hosts de prueba NCSI para que Windows detecte el portal cautivo
            //    (incluye www.msftconnecttest.com y msftconnecttest.com para /redirect).
            foreach (string probeHost in NcsiProbeHosts)
            {
                if (ct.IsCancellationRequested) return;
                var ncsiIps = await ResolveHostAddressesWithRetryAsync(probeHost, ct);
                AddPortalPortRules(ncsiIps, allowHttps: false);
            }

            using var handler = new HttpClientHandler { AllowAutoRedirect = false };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(4) };

            var outcome = await ProbePortalChainAsync(
                http,
                NcsiConnectTestUrl,
                ResolveHostAddressesWithRetryAsync,
                ct);

            if (outcome != PortalProbeOutcome.DetectedPortalRedirect && !ct.IsCancellationRequested)
            {
                var redirectOutcome = await ProbePortalChainAsync(
                    http,
                    NcsiRedirectUrl,
                    ResolveHostAddressesWithRetryAsync,
                    ct);
                if (redirectOutcome == PortalProbeOutcome.DetectedPortalRedirect)
                {
                    outcome = redirectOutcome;
                }
            }

            if (outcome != PortalProbeOutcome.DetectedPortalRedirect && !ct.IsCancellationRequested)
            {
                var rootRedirectOutcome = await ProbePortalChainAsync(
                    http,
                    NcsiRootRedirectUrl,
                    ResolveHostAddressesWithRetryAsync,
                    ct);
                if (rootRedirectOutcome == PortalProbeOutcome.DetectedPortalRedirect)
                {
                    outcome = rootRedirectOutcome;
                }
            }

            if (outcome == PortalProbeOutcome.NoRedirect && !ct.IsCancellationRequested)
            {
                outcome = await ProbePortalChainAsync(
                    http,
                    NcsiLegacyUrl,
                    ResolveHostAddressesWithRetryAsync,
                    ct);
            }

            lock (_lock)
            {
                if (_active && !ct.IsCancellationRequested)
                {
                    _lastProbeOutcome = outcome;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Ventana cancelada o cerrada
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Sondeo automático de portal cautivo finalizado.");
        }
    }

    internal enum PortalProbeOutcome
    {
        CleanInternet,
        DetectedPortalRedirect,
        NoRedirect
    }

    internal async Task<PortalProbeOutcome> ProbePortalChainAsync(
        HttpClient http,
        string startUrl,
        Func<string, CancellationToken, Task<IPAddress[]>> resolveHostAsync,
        CancellationToken ct)
    {
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? currentUrl = startUrl;
        string? detectedLandingUrl = null;
        bool sawRedirect = false;

        for (int hop = 0; hop < 6 && !string.IsNullOrEmpty(currentUrl) && !ct.IsCancellationRequested; hop++)
        {
            if (!visited.Add(currentUrl)) break;
            if (!Uri.TryCreate(currentUrl, UriKind.Absolute, out Uri? currentUri)) break;
            if (currentUri.Scheme != Uri.UriSchemeHttp && currentUri.Scheme != Uri.UriSchemeHttps) break;

            HttpResponseMessage resp;
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, currentUri);
                resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Error consultando {Url} durante sondeo de portal cautivo.", currentUri);
                break;
            }

            using (resp)
            {
                int code = (int)resp.StatusCode;
                if (code is 301 or 302 or 303 or 307 or 308 && resp.Headers.Location is not null)
                {
                    var nextUri = resp.Headers.Location.IsAbsoluteUri
                        ? resp.Headers.Location
                        : new Uri(currentUri, resp.Headers.Location);

                    if ((nextUri.Scheme == Uri.UriSchemeHttp || nextUri.Scheme == Uri.UriSchemeHttps) &&
                        !IsBlockedPortalDestination(nextUri.Host))
                    {
                        var portalIps = await resolveHostAsync(nextUri.Host, ct);
                        ushort? customPort = GetCustomPort(nextUri);
                        AddPortalPortRules(portalIps, allowHttps: true, extraPort: customPort);

                        _logger.LogInformation(
                            "Portal cautivo detectado en {Host} ({Count} IPs habilitadas en 80/443).",
                            nextUri.Host, portalIps.Length);

                        sawRedirect = true;
                        detectedLandingUrl = nextUri.ToString();
                        currentUrl = detectedLandingUrl;
                        continue;
                    }
                    break;
                }

                if (resp.IsSuccessStatusCode)
                {
                    string body = await ReadBoundedBodyAsync(resp.Content, MaxHtmlProbeBytes, ct);
                    string trimmed = body.Trim();
                    if (hop == 0 &&
                        (string.Equals(trimmed, "Microsoft Connect Test", StringComparison.Ordinal) ||
                         string.Equals(trimmed, "Microsoft NCSI", StringComparison.Ordinal)))
                    {
                        return PortalProbeOutcome.CleanInternet;
                    }

                    await AllowReferencedPortalHostsAsync(body, currentUri, resolveHostAsync, ct);

                    var navRedirect = TryExtractHtmlRedirectUrl(body, currentUri, allowCrossHostFormAction: false);
                    var anyRedirect = navRedirect ?? TryExtractHtmlRedirectUrl(body, currentUri, allowCrossHostFormAction: true);
                    if (anyRedirect != null &&
                        !IsBlockedPortalDestination(anyRedirect.Host) &&
                        !visited.Contains(anyRedirect.ToString()))
                    {
                        var portalIps = await resolveHostAsync(anyRedirect.Host, ct);
                        ushort? customPort = GetCustomPort(anyRedirect);
                        AddPortalPortRules(portalIps, allowHttps: true, extraPort: customPort);

                        _logger.LogInformation(
                            "Portal cautivo detectado vía HTML en {Host} ({Count} IPs habilitadas en 80/443).",
                            anyRedirect.Host, portalIps.Length);

                        sawRedirect = true;
                        if (navRedirect != null)
                        {
                            detectedLandingUrl = navRedirect.ToString();
                        }
                        else if (detectedLandingUrl == null)
                        {
                            detectedLandingUrl = currentUri.ToString();
                        }
                        currentUrl = anyRedirect.ToString();
                        continue;
                    }
                }

                break;
            }
        }

        if (sawRedirect && !string.IsNullOrWhiteSpace(detectedLandingUrl))
        {
            lock (_lock)
            {
                if (_active && !ct.IsCancellationRequested)
                {
                    _lastDetectedPortalUrl = detectedLandingUrl;
                    _lastProbeOutcome = PortalProbeOutcome.DetectedPortalRedirect;
                }
            }
        }

        return sawRedirect ? PortalProbeOutcome.DetectedPortalRedirect : PortalProbeOutcome.NoRedirect;
    }

    private async Task AllowReferencedPortalHostsAsync(
        string html,
        Uri currentUri,
        Func<string, CancellationToken, Task<IPAddress[]>> resolveHostAsync,
        CancellationToken ct)
    {
        foreach (string refHost in ExtractReferencedHosts(html, currentUri))
        {
            if (ct.IsCancellationRequested) break;
            if (string.Equals(refHost, currentUri.Host, StringComparison.OrdinalIgnoreCase)) continue;
            if (IsBlockedPortalDestination(refHost)) continue;

            bool allowedSubresource = SharePortalParentDomain(currentUri.Host, refHost) ||
                                      (_isHostAllowed?.Invoke(refHost) ?? false);
            if (!allowedSubresource) continue;

            var refIps = await resolveHostAsync(refHost, ct);
            AddPortalPortRules(refIps, allowHttps: true);
        }

        // Si el formulario de login envía a otro dominio del ISP (ej. telecentro.net.ar -> telecentro.com.ar),
        // abrir su host en 80/443 salvo que esté en bloqueo fijo o lista de destinos no-portal.
        try
        {
            foreach (Match formMatch in FormActionRegex.Matches(html))
            {
                if (ct.IsCancellationRequested) break;
                if (TryResolveHttpUri(formMatch.Groups[1].Value, currentUri, out var formUri) && formUri != null)
                {
                    if (string.Equals(formUri.Host, currentUri.Host, StringComparison.OrdinalIgnoreCase)) continue;
                    if (IsBlockedPortalDestination(formUri.Host)) continue;
                    var formIps = await resolveHostAsync(formUri.Host, ct);
                    AddPortalPortRules(formIps, allowHttps: true, extraPort: GetCustomPort(formUri));
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Mejor esfuerzo sobre HTML malformado
        }
    }

    private bool IsHardBlockedHost(string host)
        => !string.IsNullOrWhiteSpace(host) && (_isHostHardBlocked?.Invoke(host) ?? false);

    internal bool IsBlockedPortalDestination(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return true;
        if (IsHardBlockedHost(host)) return true;
        return DomainMatcher.MatchesAny(DisallowedPortalConsumerDomains, host);
    }

    private static ushort? GetCustomPort(Uri uri)
    {
        if (uri.IsDefaultPort || uri.Port <= 0 || uri.Port > ushort.MaxValue) return null;
        if (uri.Port == 80 || uri.Port == 443) return null;
        return (ushort)uri.Port;
    }

    private static async Task<IPAddress[]> ResolveHostAddressesWithRetryAsync(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out var literal))
            return new[] { literal };

        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                var ips = await System.Net.Dns.GetHostAddressesAsync(host, ct);
                if (ips.Length > 0) return ips;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return Array.Empty<IPAddress>();
            }
            catch
            {
                // Reintento breve por si DHCP/NRPT aún se están asentando
            }

            if (attempt == 0)
            {
                try { await Task.Delay(500, ct); } catch (OperationCanceledException) { return Array.Empty<IPAddress>(); }
            }
        }

        return Array.Empty<IPAddress>();
    }

    private static async Task<string> ReadBoundedBodyAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        try
        {
            await using var stream = await content.ReadAsStreamAsync(ct);
            byte[] buffer = new byte[maxBytes];
            int total = 0;
            while (total < maxBytes)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(total, maxBytes - total), ct);
                if (n <= 0) break;
                total += n;
            }
            return total > 0 ? Encoding.UTF8.GetString(buffer, 0, total) : string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    internal static Uri? TryExtractHtmlRedirectUrl(string html, Uri baseUri, bool allowCrossHostFormAction = false)
    {
        if (string.IsNullOrWhiteSpace(html)) return null;

        try
        {
            foreach (Match m in MetaTagRegex.Matches(html))
            {
                string tag = m.Value;
                if (!MetaRefreshHttpEquivRegex.IsMatch(tag)) continue;
                var urlMatch = MetaRefreshUrlRegex.Match(tag);
                if (urlMatch.Success && TryResolveHttpUri(urlMatch.Groups[1].Value, baseUri, out var resolved))
                {
                    return resolved;
                }
            }

            var jsMatch = JsLocationRegex.Match(html);
            if (jsMatch.Success)
            {
                string raw = jsMatch.Groups[1].Success ? jsMatch.Groups[1].Value : jsMatch.Groups[2].Value;
                if (TryResolveHttpUri(raw, baseUri, out var resolved))
                {
                    return resolved;
                }
            }

            if (allowCrossHostFormAction)
            {
                var formMatch = FormActionRegex.Match(html);
                if (formMatch.Success &&
                    TryResolveHttpUri(formMatch.Groups[1].Value, baseUri, out var formResolved) &&
                    formResolved != null &&
                    !string.Equals(formResolved.Host, baseUri.Host, StringComparison.OrdinalIgnoreCase))
                {
                    return formResolved;
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Mejor esfuerzo sobre HTML malformado
        }

        return null;
    }

    internal static IReadOnlyList<string> ExtractReferencedHosts(string html, Uri baseUri)
    {
        var hosts = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(html)) return hosts;

        try
        {
            foreach (Match m in ReferencedUrlRegex.Matches(html))
            {
                string raw = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                if (TryResolveHttpUri(raw, baseUri, out var resolved) && resolved != null)
                {
                    string h = DomainMatcher.Normalize(resolved.Host);
                    if (h.Length > 0 && seen.Add(h))
                    {
                        hosts.Add(h);
                        if (hosts.Count >= MaxReferencedHosts) break;
                    }
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Mejor esfuerzo
        }

        return hosts;
    }

    internal static bool SharePortalParentDomain(string portalHost, string candidateHost)
    {
        string? p1 = DomainMatcher.GetRegistrableDomain(portalHost);
        string? p2 = DomainMatcher.GetRegistrableDomain(candidateHost);
        return p1 != null && p2 != null && string.Equals(p1, p2, StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryResolveHttpUri(string raw, Uri baseUri, out Uri? resolved)
    {
        resolved = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        string clean = WebUtility.HtmlDecode(raw).Trim();
        if (clean.Length == 0 ||
            clean.StartsWith("#", StringComparison.Ordinal) ||
            clean.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
            clean.StartsWith("data:", StringComparison.OrdinalIgnoreCase) ||
            clean.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!Uri.TryCreate(baseUri, clean, out var candidate)) return false;
        if (candidate.Scheme != Uri.UriSchemeHttp && candidate.Scheme != Uri.UriSchemeHttps) return false;
        if (string.IsNullOrWhiteSpace(candidate.Host)) return false;

        resolved = candidate;
        return true;
    }

    private void AddPortalPortRules(IEnumerable<IPAddress> ips, bool allowHttps, ushort? extraPort = null)
    {
        lock (_lock)
        {
            if (!_active || _disposed) return;
            var remaining = _endsAtUtc - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero) return;

            foreach (var rawIp in ips)
            {
                if (!TryNormalizeValidRemoteIp(rawIp, out IPAddress ip)) continue;

                ulong httpId = _wfp.AllowIpPortTemporary(ip, 80, ProtoTcp, remaining);
                if (httpId != 0) _openedFilterIds.Add(httpId);

                if (allowHttps)
                {
                    ulong httpsId = _wfp.AllowIpPortTemporary(ip, 443, ProtoTcp, remaining);
                    if (httpsId != 0) _openedFilterIds.Add(httpsId);
                }

                if (extraPort.HasValue)
                {
                    ulong customId = _wfp.AllowIpPortTemporary(ip, extraPort.Value, ProtoTcp, remaining);
                    if (customId != 0) _openedFilterIds.Add(customId);
                }
            }
        }
    }

    /// <summary>
    /// IPs del gateway por defecto y de los servidores DNS locales que entregó la red.
    /// </summary>
    private static List<IPAddress> GetLocalGatewayAndDnsAddresses()
    {
        var result = new List<IPAddress>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                var props = ni.GetIPProperties();
                foreach (var gw in props.GatewayAddresses)
                {
                    if (TryNormalizeValidRemoteIp(gw?.Address, out var ip) && IsLocal(ip))
                    {
                        AddUnique(result, ip);
                    }
                }
                foreach (var dns in props.DnsAddresses)
                {
                    if (TryNormalizeValidRemoteIp(dns, out var ip) && IsLocal(ip))
                    {
                        AddUnique(result, ip);
                    }
                }
            }
        }
        catch { /* best-effort */ }
        return result;
    }

    /// <summary>
    /// IPs de servidores DNS públicos entregados por DHCP (ej. Telecentro WiFi calle).
    /// Se abren únicamente en puerto 53 (UDP/TCP) durante la ventana de portal cautivo.
    /// </summary>
    private static List<IPAddress> GetPublicDnsAddresses()
    {
        var result = new List<IPAddress>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                foreach (var dns in ni.GetIPProperties().DnsAddresses)
                {
                    if (TryNormalizeValidRemoteIp(dns, out var ip) && !IsLocal(ip))
                    {
                        AddUnique(result, ip);
                    }
                }
            }
        }
        catch { /* best-effort */ }
        return result;
    }

    private static bool TryNormalizeValidRemoteIp(IPAddress? rawIp, out IPAddress normalizedIp)
    {
        normalizedIp = IPAddress.None;
        if (rawIp == null) return false;
        IPAddress ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;
        if (IPAddress.IsLoopback(ip)) return false;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.None) ||
            ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.IPv6None))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0) return false;
            if ((b[0] & 0xF0) == 0xE0) return false; // multicast 224.0.0.0/4
            if (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) return false;
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6Multicast) return false;
        }

        normalizedIp = ip;
        return true;
    }

    private static void AddUnique(List<IPAddress> list, IPAddress ip)
    {
        if (!list.Any(x => x.Equals(ip))) list.Add(ip);
    }

    // Solo direcciones que no salen a internet: privadas IPv4, CGNAT, link-local IPv4/IPv6, ULA IPv6.
    internal static bool IsLocal(IPAddress ip)
    {
        if (ip == null) return false;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return false;

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 10) return true;                             // 10.0.0.0/8
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true; // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 168) return true;             // 192.168.0.0/16
            if (b[0] == 169 && b[1] == 254) return true;             // 169.254.0.0/16 (link-local)
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true; // 100.64.0.0/10 (CGNAT, común en ISP/hotspots)
            return false;
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || IsUniqueLocalV6(ip);

        return false;
    }

    private static bool IsUniqueLocalV6(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return (b[0] & 0xFE) == 0xFC;   // fc00::/7
    }
}
