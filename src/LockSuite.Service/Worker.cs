using System;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Service.Browsers;
using LockSuite.Service.CaptivePortal;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Ipc;
using LockSuite.Service.Proxy;
using LockSuite.Service.Security;
using LockSuite.Service.Trial;
using LockSuite.Service.Updates;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service;

public sealed class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly ConfigManager _configManager;
    private readonly IWfpManager _wfpManager;
    private readonly DnsResolver _dnsResolver;
    private readonly DnsConfigurator _dnsConfigurator;
    private readonly NamedPipeServer _pipeServer;
    private readonly UpdateManager _updateManager;
    private readonly TrialManager _trialManager;
    private readonly SniProxy? _sniProxy;
    private readonly CaptivePortalManager? _captivePortal;
    private readonly BrowserExtensionPolicyManager? _extensionPolicyManager;
    private readonly bool _testWfpMode;
    private readonly object _networkChangeLock = new();
    private readonly object _networkRefreshLock = new();
    private Timer? _networkChangeTimer;
    private bool _networkWatchStopped;

    public Worker(
        ILogger<Worker> logger,
        ConfigManager configManager,
        IWfpManager wfpManager,
        DnsResolver dnsResolver,
        DnsConfigurator dnsConfigurator,
        NamedPipeServer pipeServer,
        UpdateManager updateManager,
        TrialManager trialManager,
        SniProxy? sniProxy = null,
        CaptivePortalManager? captivePortal = null,
        bool testWfpMode = false,
        BrowserExtensionPolicyManager? extensionPolicyManager = null)
    {
        _logger = logger;
        _configManager = configManager;
        _wfpManager = wfpManager;
        _dnsResolver = dnsResolver;
        _dnsConfigurator = dnsConfigurator;
        _pipeServer = pipeServer;
        _updateManager = updateManager;
        _trialManager = trialManager;
        _sniProxy = sniProxy;
        _captivePortal = captivePortal;
        _testWfpMode = testWfpMode;
        _extensionPolicyManager = extensionPolicyManager;
    }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("=================================================");
        _logger.LogInformation("  Iniciando LockSuite Windows Service            ");
        _logger.LogInformation("=================================================");

        // 0. Endurecer permisos NTFS de %ProgramData%\LockSuite (remover herencia de Users)
        AclHelper.SecureProgramDataDirectory();

        // 1. Inicializar WFP (default-deny). No lanza: ante error pasa a simulación.
        var cfg = _configManager.CurrentConfig;
        _wfpManager.Initialize(cfg.FailClosed, cfg.AllowLocalNetwork);

        // Al cambiar la config: aplicar en vivo el permiso de red local, revocar IPs/caché si hubo bajas y vaciar la caché DNS.
        _configManager.ConfigChangedDetailed += OnConfigChangedDetailed;

        // 2. Capturar DNS originales del adaptador ANTES de aplicar NRPT (fallback en redes que bloquean 1.1.1.1/8.8.8.8)
        var systemDns = _dnsConfigurator.CaptureCurrentDnsServers();
        _dnsResolver.SetFallbackUpstreams(systemDns);
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        if (_captivePortal != null)
        {
            _captivePortal.Ended += OnCaptivePortalEnded;
            _updateManager.SetCaptivePortalActiveProvider(() => _captivePortal?.IsActive ?? false);
        }

        // 3. Iniciar proxy SNI transparente (Fase 2) y enlazarlo al resolutor DNS
        if (_sniProxy != null)
        {
            _sniProxy.Start();
            _dnsResolver.SetSniProxyActiveProvider(() => _sniProxy.IsListening);
        }

        // 4. Iniciar resolutor DNS local (127.0.0.1:53). No lanza: si no puede enlazar,
        //    queda IsListening=false y el servicio sigue en pie (la red sigue bloqueada).
        _dnsResolver.Start();

        // 5. Iniciar servidor IPC (Named Pipe para la GUI) de inmediato (sin esperar a PowerShell/NRPT):
        //    aplicar la regla NRPT corre en ExecuteAsync justo al entrar, evitando superar los 30 s
        //    del SCM en arranques lentos (Error 1053) y reintentando automáticamente si falla al boot.
        _pipeServer.Start();

        if (!_dnsResolver.IsListening)
        {
            _logger.LogWarning("El resolutor DNS local no pudo enlazar al iniciar: se reintentará en segundo plano y no se aplica NRPT hasta que escuche.");
        }

        // 7. Sincronizar políticas de extensiones aprobadas en el registro (best-effort)
        try
        {
            _extensionPolicyManager?.SyncPolicies(_configManager.GetEnabledExtensions());
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudieron sincronizar políticas de extensiones al iniciar.");
        }

        // 8. Iniciar verificador de actualizaciones automáticas
        _updateManager.StartPeriodicChecks();

        // 8. Si está en modo test WFP, activar auto-rollback
        if (_testWfpMode)
        {
            _logger.LogWarning("MODO TEST WFP ACTIVO: Se iniciará auto-rollback en 30 segundos.");
            _wfpManager.StartAutoRollback(TimeSpan.FromSeconds(30), () =>
            {
                _dnsConfigurator.RemoveNrptRedirect();
            });
        }

        return base.StartAsync(cancellationToken);
    }

    private void OnConfigChangedDetailed(LockSuite.Core.WhitelistConfig cfg, bool revokeDynamicIps)
    {
        try { _wfpManager.SetAllowLocalNetwork(cfg.AllowLocalNetwork); } catch (Exception ex) { _logger.LogWarning(ex, "No se pudo aplicar el permiso de red local."); }
        if (revokeDynamicIps)
        {
            try { _wfpManager.RemoveAllDynamicRules(); } catch (Exception ex) { _logger.LogWarning(ex, "No se pudieron revocar reglas dinámicas tras cambio de lista."); }
            _dnsResolver.ClearUpstreamCache();
        }
        // Vaciar la caché DNS del sistema para que los permisos o bloqueos nuevos surtan efecto inmediato.
        _dnsConfigurator.FlushDnsCache();
        try
        {
            _extensionPolicyManager?.SyncPolicies(cfg.EnabledExtensions);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudieron sincronizar políticas de extensiones tras cambio de configuración.");
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("LockSuite Windows Service está en ejecución y filtrando.");

        // Ceder el hilo inmediatamente para que StartAsync responda al SCM sin esperar a PowerShell (Error 1053).
        await Task.Yield();

        EnsureDnsAndNrptReady(stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                // Si el resolutor DNS, el proxy SNI o la regla NRPT todavía no quedaron listos (p. ej. tras actualización),
                // reintentar cada 1,5 s en lugar de esperar los 10 s normales.
                bool sniReady = _sniProxy == null || _sniProxy.IsListening || _testWfpMode;
                int delayMs = (_dnsResolver.IsListening && sniReady && (_dnsConfigurator.IsNrptApplied || _testWfpMode))
                    ? 10_000
                    : 1_500;
                await Task.Delay(delayMs, stoppingToken);

                EnsureDnsAndNrptReady(stoppingToken);

                // Modo de prueba descartable: si venció y está en AutoRemove, desinstala solo.
                // (El flujo Prompt NO borra nada acá: espera la decisión del usuario desde la GUI.)
                _trialManager.CheckAutoRemove();

                _logger.LogDebug("Estado LockSuite: Reglas dinámicas={Rules}, Consultas={Queries} (Permitidas={Allowed}, Bloqueadas={Blocked}), DNS escuchando={Dns}, SNI={Sni}",
                    _wfpManager.ActiveDynamicRulesCount,
                    _dnsResolver.TotalQueries,
                    _dnsResolver.AllowedQueries,
                    _dnsResolver.BlockedQueries,
                    _dnsResolver.IsListening,
                    _sniProxy?.IsListening ?? false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void EnsureDnsAndNrptReady(CancellationToken stoppingToken)
    {
        if (stoppingToken.IsCancellationRequested) return;

        try
        {
            if (_sniProxy != null && !_sniProxy.IsListening && !_testWfpMode)
            {
                _sniProxy.Start();
            }

            if (!_dnsResolver.IsListening && !_testWfpMode)
            {
                _dnsResolver.Start();
            }

            if (!_dnsResolver.IsListening)
            {
                if (_dnsConfigurator.IsNrptApplied && !stoppingToken.IsCancellationRequested)
                {
                    _dnsConfigurator.RemoveNrptRedirect();
                }
                return;
            }

            if (!_dnsConfigurator.IsNrptApplied &&
                !(_captivePortal?.IsActive ?? false) &&
                !stoppingToken.IsCancellationRequested)
            {
                if (_dnsConfigurator.ApplyNrptRedirect())
                {
                    _dnsConfigurator.FlushDnsCache();
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error al asegurar resolutor DNS / redirección NRPT.");
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("Deteniendo LockSuite Windows Service (parada ordenada)...");
        _dnsConfigurator.BeginShutdown();

        _configManager.ConfigChangedDetailed -= OnConfigChangedDetailed;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
        if (_captivePortal != null)
        {
            _captivePortal.Ended -= OnCaptivePortalEnded;
        }
        lock (_networkChangeLock)
        {
            _networkWatchStopped = true;
            _networkChangeTimer?.Dispose();
            _networkChangeTimer = null;
        }

        // Esperar si hay un refresco de DNS fallback en vuelo antes de desmontar componentes.
        lock (_networkRefreshLock) { }

        // 0. Detener timer de portal cautivo antes de revertir NRPT (evita carrera en apagado)
        try { _captivePortal?.Dispose(); } catch { }

        // 1. Detener IPC y actualizador
        _pipeServer.Stop();
        _updateManager.Dispose();

        // 2. Detener ExecuteAsync antes de cerrar proxy/DNS para evitar reintentos en paralelo
        await base.StopAsync(cancellationToken);

        // 3. Detener proxy SNI (espera drenaje acotado de conexiones)
        try { _sniProxy?.Stop(); } catch { }

        // 4. Restaurar DNS del sistema
        _dnsConfigurator.RemoveNrptRedirect();

        // 5. Detener resolutor DNS (espera drenaje acotado de consultas)
        _dnsResolver.Stop();

        // 6. Breve espera de drenaje de clientes IPC antes de revertir filtros WFP
        await Task.Delay(150);

        // 7. Revertir filtros WFP.
        _wfpManager.Rollback();

        _logger.LogInformation("LockSuite Windows Service detenido correctamente. Conectividad restaurada.");
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e) => ScheduleNetworkDnsRefresh();

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => ScheduleNetworkDnsRefresh();

    private void OnCaptivePortalEnded()
    {
        _dnsResolver.ClearUpstreamCache();
        _dnsResolver.ResetUpstreamPreference();
        ScheduleNetworkDnsRefresh(delayMs: 500);
    }

    private void ScheduleNetworkDnsRefresh(int delayMs = 1500)
    {
        // Debounce para esperar a que DHCP termine de entregar IP/DNS al cambiar de red Wi-Fi.
        lock (_networkChangeLock)
        {
            if (_networkWatchStopped) return;
            _networkChangeTimer?.Dispose();
            _networkChangeTimer = new Timer(_ => RefreshSystemDnsFallbacks(), null, delayMs, Timeout.Infinite);
        }
    }

    private bool IsNetworkWatchStopped()
    {
        lock (_networkChangeLock)
        {
            return _networkWatchStopped;
        }
    }

    private void RefreshSystemDnsFallbacks()
    {
        lock (_networkRefreshLock)
        {
            if (IsNetworkWatchStopped()) return;

            try
            {
                var systemDns = _dnsConfigurator.CaptureCurrentDnsServers();
                _dnsResolver.SetFallbackUpstreams(systemDns);
                _dnsResolver.ClearUpstreamCache();

                if (IsNetworkWatchStopped()) return;
                _dnsConfigurator.FlushDnsCache();

                if (IsNetworkWatchStopped()) return;
                _updateManager.NotifyNetworkReady();

                _logger.LogInformation(
                    "Cambio de red detectado: DNS fallback actualizados ({Count} servidores).",
                    systemDns.Count);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error al refrescar los servidores DNS tras cambio de red.");
            }
        }
    }
}
