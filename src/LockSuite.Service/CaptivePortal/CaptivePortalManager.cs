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
        "copilot.microsoft.com",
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
        "t.me",
        "duckduckgo.com",
        "yahoo.com",
        "search.yahoo.com",
        "chatgpt.com",
        "openai.com",
        "claude.ai",
        "perplexity.ai",
        "bard.google.com",
        "gemini.google.com",
        "google.es",
        "google.co.uk",
        "google.de",
        "google.fr",
        "google.com.br",
        "google.com.mx",
        "google.ca",
        "google.com.au"
    };
    private const int MaxHtmlProbeBytes = 64 * 1024;
    private const int MaxReferencedHosts = 32;

    private static readonly Regex MetaTagRegex = new(
        @"<\s*meta\b[^>]*>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex MetaRefreshHttpEquivRegex = new(
        @"\bhttp-equiv\s*=\s*(?:""refresh""|'refresh'|refresh\b)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex MetaRefreshContentRegex = new(
        @"\bcontent\s*=\s*(?:""([^""]*)""|'([^']*)'|([^\s>]+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex MetaRefreshInnerUrlRegex = new(
        @"\burl\s*=\s*[""']?([^""'\s>;]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex JsLocationRegex = new(
        @"(?:(?:window|top|self)\.)?location(?:\.href)?\s*=\s*[""']([^""']+)[""']|location\.(?:replace|assign)\(\s*[""']([^""']+)[""']\s*\)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex FormActionRegex = new(
        @"<\s*form\b[^>]*\baction\s*=\s*(?:""([^""]+)""|'([^']+)'|([^\s>""']+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex ReferencedUrlRegex = new(
        @"\b(?:src|href|action)\s*=\s*(?:""([^""]+)""|'([^']+)'|([^\s>""']+))|(https?://[^\s""'<>\\)]+)",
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
    private readonly object _nrptLock = new();
    private readonly List<ulong> _openedFilterIds = new();

    private Timer? _timer;
    private CancellationTokenSource? _probeCts;
    private Task? _initialProbeTask;
    private DateTimeOffset _endsAtUtc;
    private long _windowGeneration;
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

        if ((locals is null || locals.Count == 0) && (publicDns is null || publicDns.Count == 0))
        {
            _logger.LogWarning("Modo portal cautivo no activado: no se encontraron direcciones de gateway ni DNS.");
            return 0;
        }

        int openedCount = 0;
        long generation;
        CancellationTokenSource? ownedProbeCts = null;
        bool shouldStartProbe = false;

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
            if (publicDns != null)
            {
                foreach (var dnsIp in publicDns)
                {
                    ulong udpId = _wfp.AllowIpPortTemporary(dnsIp, 53, ProtoUdp, window);
                    ulong tcpId = _wfp.AllowIpPortTemporary(dnsIp, 53, ProtoTcp, window);
                    if (udpId != 0) _openedFilterIds.Add(udpId);
                    if (tcpId != 0) _openedFilterIds.Add(tcpId);
                    if (udpId != 0 || tcpId != 0) openedCount++;
                }
            }

            if (openedCount == 0)
            {
                _logger.LogWarning("Modo portal cautivo no activado: no se pudo abrir ninguna regla temporal en WFP.");
                return 0;
            }

            generation = ++_windowGeneration;
            _endsAtUtc = DateTimeOffset.UtcNow.Add(window);
            _active = true;
            _lastDetectedPortalUrl = null;
            _lastProbeOutcome = PortalProbeOutcome.NoRedirect;

            _timer?.Dispose();
            _timer = new Timer(_ => End(), null, window, Timeout.InfiniteTimeSpan);

            if (_localAddressProvider is null)
            {
                ownedProbeCts = new CancellationTokenSource();
                _probeCts = ownedProbeCts;
                shouldStartProbe = true;
            }
            else
            {
                _initialProbeTask = null;
            }

            _logger.LogWarning(
                "Modo portal cautivo ACTIVADO por {Min} min. Gateways/DNS abiertos: {Count} (locales={Local}, DNS públicos={PublicDns}).",
                minutes, openedCount, locals?.Count ?? 0, publicDns?.Count ?? 0);
        }

        // 3. Suspender NRPT FUERA de _lock (PowerShell puede tardar segundos y bloquearía GetStatus).
        lock (_nrptLock)
        {
            bool stillActiveForThisWindow;
            lock (_lock)
            {
                stillActiveForThisWindow = _active && !_disposed && _windowGeneration == generation;
            }

            if (stillActiveForThisWindow)
            {
                _dns.SetCaptivePortalSuspended(true);
                bool removed = _dns.RemoveNrptRedirect();
                if (!removed)
                {
                    _logger.LogDebug("RemoveNrptRedirect devolvió false al iniciar portal cautivo.");
                }
                _dns.FlushDnsCache();
            }
        }

        if (shouldStartProbe && ownedProbeCts != null)
        {
            CancellationToken probeToken = ownedProbeCts.Token;
            var probeTask = Task.Run(() => DiscoverAndAllowPortalHostsAsync(ownedProbeCts, probeToken, generation), CancellationToken.None);
            lock (_lock)
            {
                if (_windowGeneration == generation && _active && !_disposed)
                {
                    _initialProbeTask = probeTask;
                }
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
            _windowGeneration++;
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
        }

        lock (_nrptLock)
        {
            bool shouldRestore;
            lock (_lock)
            {
                // Si una nueva ventana de Start() reactivó el portal mientras esperábamos _nrptLock, no restaurar NRPT.
                shouldRestore = !_active && !_disposed;
            }

            if (shouldRestore)
            {
                _dns.SetCaptivePortalSuspended(false);
                if (_isDnsListening?.Invoke() ?? true)
                {
                    _dns.ApplyNrptRedirect();
                }
                _dns.FlushDnsCache();
                _logger.LogWarning("Modo portal cautivo finalizado. Redirección DNS restaurada.");
            }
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
            _windowGeneration++;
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

        lock (_nrptLock)
        {
            try { _dns.SetCaptivePortalSuspended(false); } catch { }
        }
    }

    private void CancelProbeLocked()
    {
        // Solo cancelar sin disponer aquí: DiscoverAndAllowPortalHostsAsync dispone su propio CTS en finally.
        try { _probeCts?.Cancel(); } catch (ObjectDisposedException) { }
        _probeCts = null;
    }

    private async Task DiscoverAndAllowPortalHostsAsync(CancellationTokenSource ownedCts, CancellationToken ct, long generation)
    {
        Task? extraNcsiTask = null;
        try
        {
            // A. Resolver www.msftconnecttest.com primero para lanzar ProbePortalChainAsync de inmediato,
            //    y el resto de los hosts NCSI en paralelo en segundo plano.
            var firstIps = await ResolveHostAddressesWithRetryAsync(NcsiProbeHosts[0], ct).ConfigureAwait(false);
            AddPortalPortRules(firstIps, allowHttps: false, expectedGeneration: generation);

            extraNcsiTask = Task.WhenAll(
                NcsiProbeHosts.Skip(1).Select(async host =>
                {
                    if (ct.IsCancellationRequested) return;
                    var ncsiIps = await ResolveHostAddressesWithRetryAsync(host, ct).ConfigureAwait(false);
                    AddPortalPortRules(ncsiIps, allowHttps: false, expectedGeneration: generation);
                }));

            using var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                UseProxy = false,
                Proxy = null
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(4) };

            var outcome = await ProbePortalChainCoreAsync(
                http,
                NcsiConnectTestUrl,
                ResolveHostAddressesWithRetryAsync,
                generation,
                ct).ConfigureAwait(false);

            if (outcome != PortalProbeOutcome.DetectedPortalRedirect && !ct.IsCancellationRequested)
            {
                var redirectOutcome = await ProbePortalChainCoreAsync(
                    http,
                    NcsiRedirectUrl,
                    ResolveHostAddressesWithRetryAsync,
                    generation,
                    ct).ConfigureAwait(false);
                if (redirectOutcome == PortalProbeOutcome.DetectedPortalRedirect)
                {
                    outcome = redirectOutcome;
                }
            }

            if (outcome != PortalProbeOutcome.DetectedPortalRedirect && !ct.IsCancellationRequested)
            {
                var rootRedirectOutcome = await ProbePortalChainCoreAsync(
                    http,
                    NcsiRootRedirectUrl,
                    ResolveHostAddressesWithRetryAsync,
                    generation,
                    ct).ConfigureAwait(false);
                if (rootRedirectOutcome == PortalProbeOutcome.DetectedPortalRedirect)
                {
                    outcome = rootRedirectOutcome;
                }
            }

            if (outcome == PortalProbeOutcome.NoRedirect && !ct.IsCancellationRequested)
            {
                outcome = await ProbePortalChainCoreAsync(
                    http,
                    NcsiLegacyUrl,
                    ResolveHostAddressesWithRetryAsync,
                    generation,
                    ct).ConfigureAwait(false);
            }

            lock (_lock)
            {
                if (_active && !_disposed && _windowGeneration == generation && !ct.IsCancellationRequested)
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
        finally
        {
            if (extraNcsiTask != null)
            {
                try { await extraNcsiTask.ConfigureAwait(false); } catch { }
            }
            try { ownedCts.Dispose(); } catch { }
        }
    }

    internal enum PortalProbeOutcome
    {
        CleanInternet,
        DetectedPortalRedirect,
        NoRedirect
    }

    internal Task<PortalProbeOutcome> ProbePortalChainAsync(
        HttpClient http,
        string startUrl,
        Func<string, CancellationToken, Task<IPAddress[]>> resolveHostAsync,
        CancellationToken ct)
    {
        long? activeGen;
        lock (_lock)
        {
            activeGen = _active && !_disposed ? _windowGeneration : null;
        }
        return ProbePortalChainCoreAsync(http, startUrl, resolveHostAsync, activeGen, ct);
    }

    private async Task<PortalProbeOutcome> ProbePortalChainCoreAsync(
        HttpClient http,
        string startUrl,
        Func<string, CancellationToken, Task<IPAddress[]>> resolveHostAsync,
        long? expectedGeneration,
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
            if (IsDisallowedSsrfDestination(currentUri)) break;

            HttpResponseMessage resp;
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, currentUri);
                resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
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
                        !IsDisallowedSsrfDestination(nextUri) &&
                        !IsBlockedPortalDestination(nextUri.IdnHost))
                    {
                        var rawIps = await resolveHostAsync(nextUri.IdnHost, ct).ConfigureAwait(false);
                        var safeIps = FilterSafePortalIps(rawIps);
                        if (rawIps.Length > 0 && safeIps.Length == 0)
                        {
                            _logger.LogWarning("Redirección SSRF bloqueada para host '{Host}'.", nextUri.IdnHost);
                            break;
                        }

                        ushort? customPort = GetCustomPort(nextUri);
                        AddPortalPortRules(safeIps, allowHttps: true, extraPort: customPort, expectedGeneration: expectedGeneration);

                        _logger.LogInformation(
                            "Portal cautivo detectado en {Host} ({Count} IPs habilitadas en 80/443).",
                            nextUri.IdnHost, safeIps.Length);

                        sawRedirect = true;
                        detectedLandingUrl = nextUri.ToString();
                        currentUrl = detectedLandingUrl;
                        continue;
                    }
                    break;
                }

                if (resp.IsSuccessStatusCode)
                {
                    string body = await ReadBoundedBodyAsync(resp.Content, MaxHtmlProbeBytes, ct).ConfigureAwait(false);
                    string trimmed = body.Trim();
                    if (hop == 0 &&
                        (string.Equals(trimmed, "Microsoft Connect Test", StringComparison.Ordinal) ||
                         string.Equals(trimmed, "Microsoft NCSI", StringComparison.Ordinal)))
                    {
                        return PortalProbeOutcome.CleanInternet;
                    }

                    bool isDirectHtmlPortal = hop == 0 &&
                        (body.Contains("<html", StringComparison.OrdinalIgnoreCase) ||
                         body.Contains("<form", StringComparison.OrdinalIgnoreCase));

                    if (isDirectHtmlPortal && !IsBlockedPortalDestination(currentUri.IdnHost))
                    {
                        var selfRawIps = await resolveHostAsync(currentUri.IdnHost, ct).ConfigureAwait(false);
                        var selfSafeIps = FilterSafePortalIps(selfRawIps);
                        if (selfRawIps.Length == 0 || selfSafeIps.Length > 0)
                        {
                            AddPortalPortRules(selfSafeIps, allowHttps: true, extraPort: GetCustomPort(currentUri), expectedGeneration: expectedGeneration);
                        }
                    }

                    await AllowReferencedPortalHostsAsync(body, currentUri, resolveHostAsync, expectedGeneration, ct).ConfigureAwait(false);

                    var navRedirect = TryExtractHtmlRedirectUrl(body, currentUri, allowCrossHostFormAction: false);
                    var formCrossHost = navRedirect == null
                        ? TryExtractHtmlRedirectUrl(body, currentUri, allowCrossHostFormAction: true)
                        : null;

                    if (formCrossHost != null &&
                        !SharePortalParentDomain(currentUri.IdnHost, formCrossHost.IdnHost) &&
                        !(_isHostAllowed?.Invoke(formCrossHost.IdnHost) ?? false))
                    {
                        formCrossHost = null;
                    }

                    var anyRedirect = navRedirect ?? formCrossHost;
                    if (anyRedirect != null &&
                        !IsDisallowedSsrfDestination(anyRedirect) &&
                        !IsBlockedPortalDestination(anyRedirect.IdnHost) &&
                        !visited.Contains(anyRedirect.ToString()))
                    {
                        var rawIps = await resolveHostAsync(anyRedirect.IdnHost, ct).ConfigureAwait(false);
                        var safeIps = FilterSafePortalIps(rawIps);
                        if (rawIps.Length > 0 && safeIps.Length == 0)
                        {
                            _logger.LogWarning("Redirección HTML SSRF bloqueada para host '{Host}'.", anyRedirect.IdnHost);
                            break;
                        }

                        ushort? customPort = GetCustomPort(anyRedirect);
                        AddPortalPortRules(safeIps, allowHttps: true, extraPort: customPort, expectedGeneration: expectedGeneration);

                        _logger.LogInformation(
                            "Portal cautivo detectado vía HTML en {Host} ({Count} IPs habilitadas en 80/443).",
                            anyRedirect.IdnHost, safeIps.Length);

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

                    if (isDirectHtmlPortal && !sawRedirect)
                    {
                        sawRedirect = true;
                        detectedLandingUrl ??= currentUri.ToString();
                    }
                }

                break;
            }
        }

        if (sawRedirect && !string.IsNullOrWhiteSpace(detectedLandingUrl))
        {
            lock (_lock)
            {
                if (_active && !_disposed &&
                    (!expectedGeneration.HasValue || expectedGeneration.Value == _windowGeneration) &&
                    !ct.IsCancellationRequested)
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
        long? expectedGeneration,
        CancellationToken ct)
    {
        foreach (var (refHost, refPort) in ExtractReferencedEndpoints(html, currentUri))
        {
            if (ct.IsCancellationRequested) break;
            if (string.Equals(refHost, DomainMatcher.Normalize(currentUri.IdnHost), StringComparison.OrdinalIgnoreCase) && !refPort.HasValue)
            {
                continue;
            }
            if (IsDisallowedSsrfHost(refHost) || IsBlockedPortalDestination(refHost)) continue;

            bool allowedSubresource = string.Equals(refHost, DomainMatcher.Normalize(currentUri.IdnHost), StringComparison.OrdinalIgnoreCase) ||
                                      SharePortalParentDomain(currentUri.IdnHost, refHost) ||
                                      (_isHostAllowed?.Invoke(refHost) ?? false);
            if (!allowedSubresource) continue;

            var rawIps = await resolveHostAsync(refHost, ct).ConfigureAwait(false);
            var safeIps = FilterSafePortalIps(rawIps);
            AddPortalPortRules(safeIps, allowHttps: true, extraPort: refPort, expectedGeneration: expectedGeneration);
        }

        // Si el formulario de login envía a otro subdominio del mismo portal/ISP o a un host ya permitido,
        // abrir su host en 80/443 (y su puerto si no es estándar). Nunca abrir dominios arbitrarios de terceros.
        try
        {
            foreach (Match formMatch in FormActionRegex.Matches(html))
            {
                if (ct.IsCancellationRequested) break;
                string rawAction = GetFirstMatchedGroup(formMatch, 1, 2, 3);
                if (TryResolveHttpUri(rawAction, currentUri, out var formUri) && formUri != null)
                {
                    ushort? formPort = GetCustomPort(formUri);
                    if (string.Equals(formUri.IdnHost, currentUri.IdnHost, StringComparison.OrdinalIgnoreCase) && !formPort.HasValue)
                    {
                        continue;
                    }
                    if (IsDisallowedSsrfDestination(formUri) || IsBlockedPortalDestination(formUri.IdnHost)) continue;

                    bool allowedFormTarget =
                        string.Equals(formUri.IdnHost, currentUri.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                        SharePortalParentDomain(currentUri.IdnHost, formUri.IdnHost) ||
                        (_isHostAllowed?.Invoke(formUri.IdnHost) ?? false);
                    if (!allowedFormTarget) continue;

                    var rawIps = await resolveHostAsync(formUri.IdnHost, ct).ConfigureAwait(false);
                    var safeIps = FilterSafePortalIps(rawIps);
                    AddPortalPortRules(safeIps, allowHttps: true, extraPort: formPort, expectedGeneration: expectedGeneration);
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

    private static bool IsDisallowedSsrfDestination(Uri uri)
    {
        if (uri == null || string.IsNullOrWhiteSpace(uri.IdnHost)) return true;
        return IsDisallowedSsrfHost(uri.IdnHost);
    }

    internal static bool IsDisallowedSsrfHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return true;
        string clean = host.Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        if (clean.Length == 0) return true;

        if (clean == "localhost" || clean.EndsWith(".localhost", StringComparison.Ordinal) || clean == "ip6-localhost")
        {
            return true;
        }

        if (IPAddress.TryParse(clean, out var literalIp))
        {
            return IsDisallowedSsrfIp(literalIp);
        }

        return false;
    }

    internal static bool IsDisallowedSsrfIp(IPAddress? rawIp)
    {
        if (rawIp == null) return true;
        IPAddress ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.None) ||
            ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.IPv6None))
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0) return true;
            if ((b[0] & 0xF0) == 0xE0) return true; // multicast 224.0.0.0/4
            if (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) return true;
            if (b[0] == 169 && b[1] == 254 && b[2] == 169 && b[3] == 254) return true; // metadata cloud SSRF
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6Multicast) return true;
        }

        return false;
    }

    private static IPAddress[] FilterSafePortalIps(IPAddress[] rawIps)
    {
        if (rawIps == null || rawIps.Length == 0) return Array.Empty<IPAddress>();
        return rawIps.Where(ip => !IsDisallowedSsrfIp(ip)).ToArray();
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
                var ips = await System.Net.Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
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
                try { await Task.Delay(500, ct).ConfigureAwait(false); } catch (OperationCanceledException) { return Array.Empty<IPAddress>(); }
            }
        }

        return Array.Empty<IPAddress>();
    }

    private static async Task<string> ReadBoundedBodyAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        try
        {
            await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            byte[] buffer = new byte[maxBytes];
            int total = 0;
            while (total < maxBytes)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(total, maxBytes - total), ct).ConfigureAwait(false);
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
                var contentMatch = MetaRefreshContentRegex.Match(tag);
                if (!contentMatch.Success) continue;
                string contentVal = GetFirstMatchedGroup(contentMatch, 1, 2, 3);
                var urlMatch = MetaRefreshInnerUrlRegex.Match(contentVal);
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
                    TryResolveHttpUri(GetFirstMatchedGroup(formMatch, 1, 2, 3), baseUri, out var formResolved) &&
                    formResolved != null &&
                    !string.Equals(formResolved.IdnHost, baseUri.IdnHost, StringComparison.OrdinalIgnoreCase))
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
        foreach (var (host, _) in ExtractReferencedEndpoints(html, baseUri))
        {
            if (seen.Add(host))
            {
                hosts.Add(host);
            }
        }
        return hosts;
    }

    internal static IReadOnlyList<(string Host, ushort? Port)> ExtractReferencedEndpoints(string html, Uri baseUri)
    {
        var endpoints = new List<(string Host, ushort? Port)>();
        var seen = new HashSet<(string Host, ushort? Port)>();
        if (string.IsNullOrWhiteSpace(html)) return endpoints;

        try
        {
            foreach (Match m in ReferencedUrlRegex.Matches(html))
            {
                string raw = GetFirstMatchedGroup(m, 1, 2, 3, 4);
                if (TryResolveHttpUri(raw, baseUri, out var resolved) && resolved != null)
                {
                    string h = DomainMatcher.Normalize(resolved.IdnHost);
                    ushort? port = GetCustomPort(resolved);
                    if (h.Length > 0 && seen.Add((h, port)))
                    {
                        endpoints.Add((h, port));
                        if (endpoints.Count >= MaxReferencedHosts) break;
                    }
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Mejor esfuerzo
        }

        return endpoints;
    }

    private static string GetFirstMatchedGroup(Match m, params int[] indices)
    {
        foreach (int idx in indices)
        {
            if (idx < m.Groups.Count && m.Groups[idx].Success)
            {
                return m.Groups[idx].Value;
            }
        }
        return string.Empty;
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
        if (string.IsNullOrWhiteSpace(candidate.IdnHost)) return false;

        resolved = candidate;
        return true;
    }

    private void AddPortalPortRules(IEnumerable<IPAddress> ips, bool allowHttps, ushort? extraPort = null, long? expectedGeneration = null)
    {
        lock (_lock)
        {
            if (!_active || _disposed) return;
            if (expectedGeneration.HasValue && expectedGeneration.Value != _windowGeneration) return;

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

    private static List<NetworkInterface> GetCandidateNetworkInterfaces()
    {
        var allUp = new List<NetworkInterface>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                allUp.Add(ni);
            }
        }
        catch
        {
            return allUp;
        }

        var physical = allUp.Where(ni => !IsVirtualInterface(ni)).ToList();
        return physical.Count > 0 ? physical : allUp;
    }

    internal static bool IsVirtualInterface(NetworkInterface ni)
        => IsVirtualInterfaceName(ni.Name) || IsVirtualInterfaceName(ni.Description);

    internal static bool IsVirtualInterfaceName(string? nameOrDescription)
    {
        if (string.IsNullOrWhiteSpace(nameOrDescription)) return false;
        return nameOrDescription.Contains("vEthernet", StringComparison.OrdinalIgnoreCase) ||
               nameOrDescription.Contains("WSL", StringComparison.OrdinalIgnoreCase) ||
               nameOrDescription.Contains("Docker", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// IPs del gateway por defecto y de los servidores DNS locales que entregó la red.
    /// </summary>
    private static List<IPAddress> GetLocalGatewayAndDnsAddresses()
    {
        var result = new List<IPAddress>();
        try
        {
            foreach (var ni in GetCandidateNetworkInterfaces())
            {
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
            foreach (var ni in GetCandidateNetworkInterfaces())
            {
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
