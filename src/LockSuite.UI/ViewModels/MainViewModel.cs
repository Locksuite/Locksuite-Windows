using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Threading;
using LockSuite.Core;
using LockSuite.UI.Helpers;

namespace LockSuite.UI.ViewModels;

public sealed class MainViewModel : ViewModelBase, IDisposable
{
    private static readonly TimeSpan AdminSessionTimeout = TimeSpan.FromMinutes(15);
    private static readonly string OwnAppVersion = ResolveOwnAppVersion();

    private readonly LockSuiteClient _client = new();
    private readonly DispatcherTimer _refreshTimer;
    private readonly SemaphoreSlim _refreshSemaphore = new(1, 1);

    private bool _started;
    private bool _disposed;
    private bool _isRefreshing;
    private bool _isConnected;
    private bool _isWfpActive;
    private bool _isSimulationMode;
    private bool _isDnsListening;
    private bool _isSniProxyActive;
    private bool _sniInspectionEnabled = true;
    private long _sniAllowedConnections;
    private long _sniBlockedConnections;
    private bool _isNrptApplied;
    private bool _failClosed = true;
    private bool _learningMode = true;
    private bool _allowLocalNetwork;
    private bool _captivePortalActive;
    private string _captivePortalBannerText = "";
    private string? _captivePortalUrl;
    private int _captivePortalRemainingSeconds;
    private bool _isStartingCaptivePortal;
    private bool _isPasswordConfigured;
    private int _activeDynamicRulesCount;
    private long _totalQueries;
    private long _allowedQueries;
    private long _blockedQueries;
    private int _whitelistPatternsCount;
    private string _searchQuery = "";
    private string _userSearchQuery = "";

    // Modo de prueba
    private bool _isTrialActive;
    private bool _isTrialAwaiting;
    private bool _trialRequireTutorToRemove;
    private string _trialBannerText = "";
    private bool _trialPromptShown;

    private bool _isAuthenticated;
    private string? _sessionToken;
    private DateTimeOffset _sessionExpiresAtUtc;
    private string _statusMessage = "Conectando al servicio LockSuite...";
    private string _activeTab = "Inicio";
    private WindowsServiceState _serviceState = WindowsServiceState.Unknown;
    private string? _lastIpcError;
    private string? _serviceVersion;
    private string? _captivePortalOutcome;

    // Estado de actualización automática
    private UpdateStatusDto? _updateStatus;
    private bool _isTriggeringUpdateCheck;
    private bool _updateInstallRelaunchTriggered;

    /// <summary>Se dispara (una vez) cuando la prueba venció y espera la decisión del usuario.</summary>
    public event Action? TrialAwaitingDecision;

    /// <summary>Se dispara (una vez) cuando el servicio entra en estado Installing para relanzar la UI tras la actualización.</summary>
    public event Action<UpdateStatusDto?>? UpdateInstallingDetected;

    public bool IsConnected
    {
        get => _isConnected;
        set
        {
            if (SetProperty(ref _isConnected, value))
            {
                OnPropertyChanged(nameof(IsDnsDown));
                OnPropertyChanged(nameof(DnsSummaryText));
                OnPropertyChanged(nameof(SniSummaryText));
                OnPropertyChanged(nameof(ServiceVersionText));
                OnPropertyChanged(nameof(IsVersionMismatch));
                OnPropertyChanged(nameof(VersionMismatchWarningText));
                OnPropertyChanged(nameof(SidebarVersionText));
                OnPropertyChanged(nameof(CanCheckForUpdates));
                RaiseHeroPropertiesChanged();
                RaiseEmptyAppsPropertiesChanged();
            }
        }
    }

    public bool IsRefreshing
    {
        get => _isRefreshing;
        private set => SetProperty(ref _isRefreshing, value);
    }

    public bool IsWfpActive
    {
        get => _isWfpActive;
        set
        {
            if (SetProperty(ref _isWfpActive, value))
                RaiseHeroPropertiesChanged();
        }
    }

    public bool IsSimulationMode
    {
        get => _isSimulationMode;
        set
        {
            if (SetProperty(ref _isSimulationMode, value))
                RaiseHeroPropertiesChanged();
        }
    }

    public bool IsDnsListening
    {
        get => _isDnsListening;
        set
        {
            if (SetProperty(ref _isDnsListening, value))
            {
                OnPropertyChanged(nameof(IsDnsDown));
                OnPropertyChanged(nameof(DnsSummaryText));
                RaiseHeroPropertiesChanged();
            }
        }
    }

    /// <summary>
    /// True cuando el servicio está conectado pero el resolutor DNS local NO está escuchando
    /// (p. ej. el puerto 53 lo ocupa Docker/WSL/VPN). En ese estado el filtrado por dominio no
    /// funciona y conviene avisarlo con un cartel, no solo con un renglón de detalle (caso 3.3).
    /// </summary>
    public bool IsDnsDown => _isConnected && !_isDnsListening;

    public bool IsSniProxyActive
    {
        get => _isSniProxyActive;
        set
        {
            if (SetProperty(ref _isSniProxyActive, value))
                OnPropertyChanged(nameof(SniSummaryText));
        }
    }

    public bool SniInspectionEnabled
    {
        get => _sniInspectionEnabled;
        set
        {
            if (SetProperty(ref _sniInspectionEnabled, value))
                OnPropertyChanged(nameof(SniSummaryText));
        }
    }

    public long SniAllowedConnections
    {
        get => _sniAllowedConnections;
        set
        {
            if (SetProperty(ref _sniAllowedConnections, value))
                OnPropertyChanged(nameof(SniSummaryText));
        }
    }

    public long SniBlockedConnections
    {
        get => _sniBlockedConnections;
        set
        {
            if (SetProperty(ref _sniBlockedConnections, value))
                OnPropertyChanged(nameof(SniSummaryText));
        }
    }

    public bool IsNrptApplied
    {
        get => _isNrptApplied;
        set
        {
            if (SetProperty(ref _isNrptApplied, value))
                OnPropertyChanged(nameof(DnsSummaryText));
        }
    }

    public bool AllowLocalNetwork
    {
        get => _allowLocalNetwork;
        set => SetProperty(ref _allowLocalNetwork, value);
    }

    public bool CaptivePortalActive
    {
        get => _captivePortalActive;
        set
        {
            if (SetProperty(ref _captivePortalActive, value))
            {
                OnPropertyChanged(nameof(DnsSummaryText));
                OnPropertyChanged(nameof(SidebarStatusText));
                OnPropertyChanged(nameof(SidebarStatusBackground));
                OnPropertyChanged(nameof(SidebarStatusForeground));
                OnPropertyChanged(nameof(SidebarDotColor));
                OnPropertyChanged(nameof(TrayTooltipText));
            }
        }
    }

    public string CaptivePortalBannerText
    {
        get => _captivePortalBannerText;
        set => SetProperty(ref _captivePortalBannerText, value);
    }

    public string? CaptivePortalUrl
    {
        get => _captivePortalUrl;
        set
        {
            if (SetProperty(ref _captivePortalUrl, value))
                OnPropertyChanged(nameof(HasCaptivePortalUrl));
        }
    }

    public bool HasCaptivePortalUrl => !string.IsNullOrWhiteSpace(_captivePortalUrl);

    public int CaptivePortalRemainingSeconds
    {
        get => _captivePortalRemainingSeconds;
        set
        {
            if (SetProperty(ref _captivePortalRemainingSeconds, value))
            {
                OnPropertyChanged(nameof(CaptivePortalRemainingDisplay));
                OnPropertyChanged(nameof(TrayTooltipText));
            }
        }
    }

    public string CaptivePortalRemainingDisplay
    {
        get
        {
            int s = Math.Max(0, _captivePortalRemainingSeconds);
            return $"{s / 60:00}:{s % 60:00}";
        }
    }

    public bool IsStartingCaptivePortal
    {
        get => _isStartingCaptivePortal;
        set => SetProperty(ref _isStartingCaptivePortal, value);
    }

    public string SidebarStatusText
    {
        get
        {
            if (!IsConnected) return "Sin conexión";
            if (IsSimulationMode || !IsWfpActive || IsDnsDown) return "Atención";
            if (CaptivePortalActive) return "Portal Wi-Fi";
            return "Protegido";
        }
    }

    public string SidebarStatusBackground
    {
        get
        {
            if (!IsConnected) return "#FCE8E6";
            if (IsSimulationMode || !IsWfpActive || IsDnsDown) return "#FEF7E0";
            if (CaptivePortalActive) return "#E8F0FE";
            return "#E6F4EA";
        }
    }

    public string SidebarStatusForeground
    {
        get
        {
            if (!IsConnected) return "#C5221F";
            if (IsSimulationMode || !IsWfpActive || IsDnsDown) return "#B06000";
            if (CaptivePortalActive) return "#1967D2";
            return "#137333";
        }
    }

    public string SidebarDotColor
    {
        get
        {
            if (!IsConnected) return "#D93025";
            if (IsSimulationMode || !IsWfpActive || IsDnsDown) return "#F9AB00";
            if (CaptivePortalActive) return "#1967D2";
            return "#1E8E3E";
        }
    }

    public string TrayTooltipText
    {
        get
        {
            if (!IsConnected)
            {
                return _serviceState switch
                {
                    WindowsServiceState.NotInstalled => $"LockSuite {AppVersionText} — Servicio no instalado",
                    WindowsServiceState.Stopped => $"LockSuite {AppVersionText} — Servicio detenido",
                    WindowsServiceState.StartPending => $"LockSuite {AppVersionText} — Iniciando servicio...",
                    WindowsServiceState.StopPending => $"LockSuite {AppVersionText} — Deteniendo servicio...",
                    WindowsServiceState.AccessDenied => $"LockSuite {AppVersionText} — Acceso denegado",
                    WindowsServiceState.Unknown when string.IsNullOrWhiteSpace(_lastIpcError) =>
                        $"LockSuite {AppVersionText} — Conectando...",
                    _ => $"LockSuite {AppVersionText} — Sin conexión"
                };
            }
            if (IsDnsDown) return $"LockSuite {AppVersionText} — DNS detenido (red bloqueada)";
            if (IsSimulationMode) return $"LockSuite {AppVersionText} — Modo simulación";
            if (!IsWfpActive) return $"LockSuite {AppVersionText} — Filtro en espera";
            if (CaptivePortalActive) return $"LockSuite {AppVersionText} — Portal cautivo ({CaptivePortalRemainingDisplay})";
            if (HasUpdateAvailable) return $"LockSuite {AppVersionText} — Actualización disponible";
            return $"LockSuite {AppVersionText} — Protección activa";
        }
    }

    // ----------------- Versión instalada y actualizaciones -----------------

    public string AppVersionText => $"v{OwnAppVersion}";

    public string ServiceVersionText
    {
        get
        {
            string? svc = NormalizeVersionString(_serviceVersion);
            if (!string.IsNullOrWhiteSpace(svc)) return $"v{svc}";
            return IsConnected ? "Desconocida" : "Sin conexión";
        }
    }

    public bool IsVersionMismatch =>
        IsConnected
        && !string.IsNullOrWhiteSpace(_serviceVersion)
        && !VersionsEqual(OwnAppVersion, _serviceVersion);

    public string VersionMismatchWarningText => IsVersionMismatch
        ? $"La interfaz ({AppVersionText}) y el servicio ({ServiceVersionText}) tienen distinta versión. Si acabás de actualizar, cerrá y volvé a abrir LockSuite o reiniciá el equipo."
        : "";

    public string SidebarVersionText => IsVersionMismatch
        ? $"UI {AppVersionText} · Svc {ServiceVersionText}"
        : AppVersionText;

    public string UpdateState => _updateStatus?.State ?? "Idle";

    public string UpdateErrorText => _updateStatus?.LastError ?? "";

    public bool HasUpdateError => !string.IsNullOrWhiteSpace(UpdateErrorText);

    public string UpdateLastCheckText => _updateStatus?.LastCheckUtc is DateTimeOffset utc
        ? utc.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss")
        : "Sin comprobaciones en esta sesión";

    public bool IsUpdateBusy =>
        _isTriggeringUpdateCheck
        || string.Equals(UpdateState, "Checking", StringComparison.OrdinalIgnoreCase)
        || string.Equals(UpdateState, "Downloading", StringComparison.OrdinalIgnoreCase)
        || string.Equals(UpdateState, "Verifying", StringComparison.OrdinalIgnoreCase)
        || string.Equals(UpdateState, "Installing", StringComparison.OrdinalIgnoreCase);

    public bool IsUpdateInstalling =>
        string.Equals(UpdateState, "Installing", StringComparison.OrdinalIgnoreCase);

    public bool IsUpdateFailed =>
        string.Equals(UpdateState, "Failed", StringComparison.OrdinalIgnoreCase);

    public bool HasUpdateAvailable =>
        string.Equals(UpdateState, "Available", StringComparison.OrdinalIgnoreCase)
        || string.Equals(UpdateState, "Downloading", StringComparison.OrdinalIgnoreCase)
        || string.Equals(UpdateState, "Verifying", StringComparison.OrdinalIgnoreCase);

    public bool CanCheckForUpdates =>
        IsConnected
        && !IsUpdateBusy
        && (_updateStatus?.CanRetryNow ?? true);

    public string UpdateStatusSummary
    {
        get
        {
            string? avail = NormalizeVersionString(_updateStatus?.AvailableVersion);
            string? cur = NormalizeVersionString(_updateStatus?.CurrentVersion);
            return UpdateState switch
            {
                "Checking" => "Buscando...",
                "UpToDate" => !string.IsNullOrWhiteSpace(cur) ? $"Actualizado (v{cur})" : "Actualizado",
                "Available" => !string.IsNullOrWhiteSpace(avail)
                    ? $"Disponible: v{avail}"
                    : "Actualización disponible",
                "Downloading" => _updateStatus?.DownloadPercent is int pct
                    ? $"Descargando {pct}%"
                    : "Descargando...",
                "Verifying" => "Verificando...",
                "Installing" => !string.IsNullOrWhiteSpace(avail)
                    ? $"Instalando v{avail}..."
                    : "Instalando...",
                "Failed" => !string.IsNullOrWhiteSpace(UpdateErrorText)
                    ? $"Error: {UpdateErrorText}"
                    : "Error al comprobar o instalar actualización",
                _ => "Actualizado / en espera"
            };
        }
    }

    public string UpdateInstallBannerText
    {
        get
        {
            string? avail = NormalizeVersionString(_updateStatus?.AvailableVersion);
            return !string.IsNullOrWhiteSpace(avail)
                ? $"Actualizando LockSuite a v{avail}... La app se reiniciará en unos segundos."
                : "Actualizando LockSuite... La app se reiniciará en unos segundos.";
        }
    }

    public string UpdateProgressBannerText
    {
        get
        {
            string? avail = NormalizeVersionString(_updateStatus?.AvailableVersion);
            string verLabel = !string.IsNullOrWhiteSpace(avail) ? $" v{avail}" : "";
            return UpdateState switch
            {
                "Downloading" when _updateStatus?.DownloadPercent is int pct =>
                    $"Descargando actualización de LockSuite{verLabel} ({pct}%)...",
                "Downloading" => $"Descargando actualización de LockSuite{verLabel}...",
                "Verifying" => $"Verificando integridad de la actualización{verLabel}...",
                "Available" => $"Nueva versión de LockSuite{verLabel} disponible. Preparando descarga...",
                _ => ""
            };
        }
    }

    public bool FailClosed
    {
        get => _failClosed;
        set
        {
            if (SetProperty(ref _failClosed, value))
                OnPropertyChanged(nameof(FailClosedSummaryText));
        }
    }

    public string DnsSummaryText
    {
        get
        {
            if (!IsConnected) return "Sin conexión con el servicio";
            if (!IsDnsListening) return "Puerto 53 ocupado — Resolutor detenido";
            if (CaptivePortalActive) return "127.0.0.1:53 (UDP/TCP) — NRPT suspendido por portal cautivo";
            if (IsNrptApplied) return "127.0.0.1:53 (UDP/TCP) — Redirección NRPT Activa";
            return "127.0.0.1:53 (UDP/TCP) — NRPT pendiente";
        }
    }

    public string SniSummaryText
    {
        get
        {
            if (!IsConnected) return "Sin conexión con el servicio";
            if (!SniInspectionEnabled) return "Desactivada por el tutor";
            if (IsSniProxyActive) return $"Activa (127.0.0.1:443/80) — Permitidas: {SniAllowedConnections}, Bloqueadas: {SniBlockedConnections}";
            return "Inactiva (puerto 443/80 no disponible)";
        }
    }

    public string FailClosedSummaryText => FailClosed
        ? "Fail-Closed (Cerrado por defecto)"
        : "Fail-Open";

    public string HeroBannerBackground
    {
        get
        {
            if (!IsConnected) return "#991B1B";
            if (IsSimulationMode) return "#B45309";
            if (!IsWfpActive) return "#991B1B";
            if (IsDnsDown) return "#B45309";
            return "#1E40AF";
        }
    }

    public string HeroBannerTitle
    {
        get
        {
            if (!IsConnected)
            {
                return _serviceState switch
                {
                    WindowsServiceState.NotInstalled => "Servicio LockSuite no instalado",
                    WindowsServiceState.Stopped => "Servicio LockSuite detenido",
                    WindowsServiceState.StartPending => "Iniciando servicio LockSuite...",
                    WindowsServiceState.StopPending => "Deteniendo servicio LockSuite...",
                    WindowsServiceState.AccessDenied => "Acceso denegado al consultar el servicio",
                    _ => "Sin conexión con el servicio LockSuite"
                };
            }
            if (IsSimulationMode) return "Modo Simulación — Sin Filtrado Real";
            if (!IsWfpActive) return "Filtro WFP Inactivo — Protección Detenida";
            if (IsDnsDown) return "Resolutor DNS Detenido — Red Bloqueada";
            return "Protección por Lista Blanca Activa";
        }
    }

    public string HeroBannerSubtitle
    {
        get
        {
            if (!IsConnected)
            {
                return _serviceState switch
                {
                    WindowsServiceState.NotInstalled =>
                        "El servicio de Windows LockSuiteService no está instalado (ERROR 1060). Ejecutá el instalador de LockSuite nuevamente como Administrador para registrar el servicio.",
                    WindowsServiceState.Stopped =>
                        "El servicio LockSuiteService está instalado pero detenido. Inicialo como Administrador (sc start LockSuiteService) o reiniciá el equipo.",
                    WindowsServiceState.StartPending =>
                        "LockSuiteService está iniciando en segundo plano. Esperá unos segundos y volvé a actualizar.",
                    WindowsServiceState.StopPending =>
                        "LockSuiteService se está deteniendo en este momento. Esperá unos segundos.",
                    WindowsServiceState.AccessDenied =>
                        "Windows denegó el acceso de consulta al servicio LockSuiteService y no respondió por IPC. Verificá que el servicio esté iniciado como Administrador.",
                    WindowsServiceState.Running when !string.IsNullOrWhiteSpace(_lastIpcError) =>
                        $"LockSuiteService está en ejecución, pero falló la comunicación IPC: {_lastIpcError}",
                    _ => !string.IsNullOrWhiteSpace(_lastIpcError)
                        ? $"No se pudo contactar al servicio LockSuite ({_lastIpcError}). Verificá que LockSuiteService esté instalado y en ejecución."
                        : "No se pudo contactar al servicio LockSuite. Verificá que LockSuiteService esté en ejecución."
                };
            }
            if (IsSimulationMode)
                return "El servicio no pudo aplicar los filtros WFP por falta de privilegios de administrador. La navegación no está protegida.";
            if (!IsWfpActive)
                return "El servicio está conectado, pero los filtros WFP de salida no están aplicados en este momento.";
            if (IsDnsDown)
                return "El puerto 53 está ocupado por otro programa. El bloqueo Fail-Closed sigue activo, pero los sitios permitidos pueden no abrir.";
            return "Todo internet está bloqueado por defecto. Solo las conexiones a sitios permitidos en la lista son resueltas y autorizadas temporalmente en WFP.";
        }
    }

    public string DisconnectedBannerText => _serviceState switch
    {
        WindowsServiceState.NotInstalled =>
            "El servicio LockSuiteService NO está instalado en Windows (ERROR 1060). La navegación no está siendo filtrada. Reinstalá LockSuite como Administrador.",
        WindowsServiceState.Stopped =>
            "El servicio LockSuiteService está detenido. Inicialo como Administrador o reiniciá el equipo para reactivar el filtrado.",
        WindowsServiceState.StartPending =>
            "El servicio LockSuiteService está iniciando. Esperá unos segundos...",
        WindowsServiceState.StopPending =>
            "El servicio LockSuiteService se está deteniendo. Esperá unos segundos...",
        WindowsServiceState.AccessDenied =>
            "Windows denegó el acceso al estado de LockSuiteService y falló la comunicación IPC. Verificá que el servicio esté corriendo como Administrador.",
        WindowsServiceState.Running when !string.IsNullOrWhiteSpace(_lastIpcError) =>
            $"LockSuiteService está corriendo, pero rechazó o falló la conexión IPC: {_lastIpcError}",
        _ => "Sin conexión con el servicio LockSuite. El estado mostrado puede no reflejar la protección real. Verifique que el servicio esté en ejecución."
    };

    private void RaiseHeroPropertiesChanged()
    {
        OnPropertyChanged(nameof(HeroBannerBackground));
        OnPropertyChanged(nameof(HeroBannerTitle));
        OnPropertyChanged(nameof(HeroBannerSubtitle));
        OnPropertyChanged(nameof(DisconnectedBannerText));
        OnPropertyChanged(nameof(SidebarStatusText));
        OnPropertyChanged(nameof(SidebarStatusBackground));
        OnPropertyChanged(nameof(SidebarStatusForeground));
        OnPropertyChanged(nameof(SidebarDotColor));
        OnPropertyChanged(nameof(TrayTooltipText));
    }

    public bool LearningMode
    {
        get => _learningMode;
        set => SetProperty(ref _learningMode, value);
    }

    public bool IsPasswordConfigured
    {
        get => _isPasswordConfigured;
        set => SetProperty(ref _isPasswordConfigured, value);
    }

    public int ActiveDynamicRulesCount
    {
        get => _activeDynamicRulesCount;
        set => SetProperty(ref _activeDynamicRulesCount, value);
    }

    public long TotalQueries
    {
        get => _totalQueries;
        set => SetProperty(ref _totalQueries, value);
    }

    public long AllowedQueries
    {
        get => _allowedQueries;
        set => SetProperty(ref _allowedQueries, value);
    }

    public long BlockedQueries
    {
        get => _blockedQueries;
        set => SetProperty(ref _blockedQueries, value);
    }

    public int WhitelistPatternsCount
    {
        get => _whitelistPatternsCount;
        set => SetProperty(ref _whitelistPatternsCount, value);
    }

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (SetProperty(ref _searchQuery, value ?? ""))
            {
                OnPropertyChanged(nameof(HasSearchQuery));
                ApplyPackFilter();
            }
        }
    }

    public string UserSearchQuery
    {
        get => _userSearchQuery;
        set
        {
            if (SetProperty(ref _userSearchQuery, value ?? ""))
            {
                OnPropertyChanged(nameof(HasUserSearchQuery));
                ApplyUserAppFilter();
            }
        }
    }

    public bool HasSearchQuery => !string.IsNullOrWhiteSpace(_searchQuery);
    public bool HasUserSearchQuery => !string.IsNullOrWhiteSpace(_userSearchQuery);
    public bool HasFilteredPacks => FilteredPacks.Count > 0;
    public bool HasRecentBlocked => RecentBlocked.Count > 0;

    public bool IsTrialActive
    {
        get => _isTrialActive;
        set => SetProperty(ref _isTrialActive, value);
    }

    public bool IsTrialAwaiting
    {
        get => _isTrialAwaiting;
        set => SetProperty(ref _isTrialAwaiting, value);
    }

    public bool TrialRequireTutorToRemove
    {
        get => _trialRequireTutorToRemove;
        set => SetProperty(ref _trialRequireTutorToRemove, value);
    }

    public string TrialBannerText
    {
        get => _trialBannerText;
        set => SetProperty(ref _trialBannerText, value);
    }

    public bool IsAuthenticated
    {
        get => _isAuthenticated;
        set => SetProperty(ref _isAuthenticated, value);
    }

    public string? SessionToken => _sessionToken;

    public string StatusMessage
    {
        get => _statusMessage;
        set => SetProperty(ref _statusMessage, value);
    }

    public string ActiveTab
    {
        get => _activeTab;
        set => SetProperty(ref _activeTab, value);
    }

    public ObservableCollection<PackViewModel> Packs { get; } = new();

    public ObservableCollection<PackViewModel> FilteredPacks { get; } = new();

    /// <summary>
    /// Paquetes que se muestran como tarjeta "Permitir X" (Gmail, Chat, Drive, Fotos, prog.co.il,
    /// mitmachim.top), en el orden del catalogo. Son las mismas instancias que en <see cref="Packs"/>.
    /// </summary>
    public ObservableCollection<PackViewModel> ServicePacks { get; } = new();

    /// <summary>Aplicaciones permitidas para el lanzador principal del usuario.</summary>
    public ObservableCollection<AppShortcutViewModel> UserApps { get; } = new();
    public ObservableCollection<AppShortcutViewModel> FilteredUserApps { get; } = new();

    /// <summary>Otros sitios personalizados permitidos por el tutor (fuera del catálogo de tarjetas).</summary>
    public ObservableCollection<AppShortcutViewModel> CustomUserApps { get; } = new();
    public ObservableCollection<AppShortcutViewModel> FilteredCustomUserApps { get; } = new();

    public bool HasAnyUserApps => FilteredUserApps.Count > 0 || FilteredCustomUserApps.Count > 0;
    public bool HasCustomUserApps => FilteredCustomUserApps.Count > 0;
    public bool HasGoogleAccountShortcut => FilteredUserApps.Any(a => a.Key == ServiceVisualRegistry.GoogleAccountLoginId);

    public string GoogleAccountTipText
    {
        get
        {
            bool gmailEnabled = ServicePacks.Any(p =>
                p.Enabled && !p.IsOpenUrlBlocked &&
                string.Equals(p.Id, Presets.IdGmail, StringComparison.OrdinalIgnoreCase));
            return gmailEnabled
                ? "¿Todavía no iniciaste sesión en Google? Usá la tarjeta «Abrir Mail si no está abierta la cuenta» (accounts.google.com) primero para entrar a Gmail, Drive, Docs o cualquier app de Google."
                : "¿Todavía no iniciaste sesión en Google? Usá la tarjeta «Iniciar sesión en Google (cuenta)» (accounts.google.com) primero para entrar a Drive, Docs o cualquier app de Google habilitada.";
        }
    }

    public string EmptyAppsTitle
    {
        get
        {
            if (!IsConnected) return HeroBannerTitle;
            return HasUserSearchQuery
                ? "No se encontraron aplicaciones que coincidan con tu búsqueda"
                : "No hay aplicaciones habilitadas para mostrar";
        }
    }

    public string EmptyAppsSubtitle
    {
        get
        {
            if (!IsConnected) return DisconnectedBannerText;
            return HasUserSearchQuery
                ? "Probá borrar o cambiar el texto de búsqueda."
                : "Pedile al administrador que habilite servicios en Configuración.";
        }
    }

    public bool ShowClearUserSearchButton => IsConnected && HasUserSearchQuery;

    public string? CaptivePortalOutcome => _captivePortalOutcome;

    private void RaiseEmptyAppsPropertiesChanged()
    {
        OnPropertyChanged(nameof(EmptyAppsTitle));
        OnPropertyChanged(nameof(EmptyAppsSubtitle));
        OnPropertyChanged(nameof(ShowClearUserSearchButton));
    }

    public ObservableCollection<BlockedDomainEvent> RecentBlocked { get; } = new();

    /// <summary>Extensiones de navegador aprobadas del catalogo de LockSuite (seccion discreta Extensiones).</summary>
    public ObservableCollection<ExtensionItemViewModel> Extensions { get; } = new(ExtensionItemViewModel.BuildList(ExtensionsCatalog.DefaultEnabledIds()));

    public ObservableCollection<ExtensionItemViewModel> FilteredExtensions { get; } = new();

    private string _extensionSearchQuery = "";

    public string ExtensionSearchQuery
    {
        get => _extensionSearchQuery;
        set
        {
            string norm = value ?? "";
            if (SetProperty(ref _extensionSearchQuery, norm))
            {
                OnPropertyChanged(nameof(HasExtensionSearchQuery));
                ApplyExtensionFilter();
            }
        }
    }

    public bool HasExtensionSearchQuery => !string.IsNullOrWhiteSpace(_extensionSearchQuery);
    public bool HasAnyFilteredExtensions => FilteredExtensions.Count > 0;
    public string ExtensionsSummaryText => $"{Extensions.Count(e => e.Enabled)} de {Extensions.Count} agregadas";

    private IReadOnlyList<RunningBrowserInfo> _runningBrowsers = Array.Empty<RunningBrowserInfo>();

    public bool HasRunningBrowsers => _runningBrowsers.Count > 0;
    public bool HasRunningChromiumPolicyBrowser => _runningBrowsers.Any(b => !string.IsNullOrWhiteSpace(b.PolicySchemeUrl));
    public string RunningBrowsersSummaryText => HasRunningBrowsers
        ? $"Navegadores activos (incluso en segundo plano): {string.Join(", ", _runningBrowsers.Select(b => b.DisplayName))}. Cerrarlos con la X a veces deja procesos ocultos; reinicialos abajo para aplicar cambios al instante."
        : "";

    public MainViewModel()
    {
        ApplyExtensionFilter();
        _refreshTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(3)
        };
        _refreshTimer.Tick += async (_, _) => await RefreshDataAsync();
    }

    public void Start()
    {
        if (_disposed || _started) return;
        _started = true;
        _refreshTimer.Start();
        _ = RefreshDataAsync();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _refreshTimer.Stop();
        _refreshSemaphore.Dispose();
    }

    // Evita refrescos superpuestos: el temporizador dispara cada 3 s y, si el servicio tarda en
    // responder, antes se acumulaban consultas (y ventanas "colgadas") una encima de otra.
    private int _pauseRefreshCount;

    /// <summary>
    /// Pausa temporalmente el refresco periódico mientras hay diálogos modales abiertos,
    /// evitando que el timer pise cambios pendientes en la UI.
    /// </summary>
    public IDisposable PauseRefresh() => new RefreshPauseScope(this);

    private sealed class RefreshPauseScope : IDisposable
    {
        private readonly MainViewModel _owner;
        private int _disposed;

        public RefreshPauseScope(MainViewModel owner)
        {
            _owner = owner;
            Interlocked.Increment(ref _owner._pauseRefreshCount);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                Interlocked.Decrement(ref _owner._pauseRefreshCount);
            }
        }
    }

    public Task RefreshDataAsync() => RefreshDataAsync(force: false);

    public async Task RefreshDataAsync(bool force)
    {
        if (_disposed) return;
        if (Volatile.Read(ref _pauseRefreshCount) > 0 && !force) return;

        if (force)
        {
            await _refreshSemaphore.WaitAsync();
        }
        else if (!await _refreshSemaphore.WaitAsync(0))
        {
            return;
        }

        IsRefreshing = true;
        try
        {
            if (_disposed) return;

            // Consulta rápida al SCM antes de esperar 3 s de timeout del pipe si está detenido/no instalado.
            var probedState = await Task.Run(() => WindowsServiceProbe.QueryState());
            if (probedState is WindowsServiceState.Stopped or WindowsServiceState.NotInstalled or WindowsServiceState.StopPending)
            {
                HandleDisconnectedState(probedState, null);
                return;
            }

            var (status, ipcError) = await _client.GetStatusDetailedAsync();
            if (status != null)
            {
                _serviceState = WindowsServiceState.Running;
                _lastIpcError = null;

                bool versionChanged = !string.IsNullOrWhiteSpace(_serviceVersion)
                    && !string.IsNullOrWhiteSpace(status.ServiceVersion)
                    && !string.Equals(_serviceVersion, status.ServiceVersion, StringComparison.OrdinalIgnoreCase);

                if (!string.Equals(_serviceVersion, status.ServiceVersion, StringComparison.OrdinalIgnoreCase))
                {
                    _serviceVersion = status.ServiceVersion;
                    OnPropertyChanged(nameof(ServiceVersionText));
                    OnPropertyChanged(nameof(IsVersionMismatch));
                    OnPropertyChanged(nameof(VersionMismatchWarningText));
                    OnPropertyChanged(nameof(SidebarVersionText));
                }

                if (versionChanged)
                {
                    ClearLocalSession();
                }

                // Expiración local sincronizada con el servidor (15 min)
                if (IsAuthenticated && DateTimeOffset.UtcNow >= _sessionExpiresAtUtc)
                {
                    ClearLocalSession();
                }

                // Actualizar primero los flags de estado antes de IsConnected = true, para evitar que
                // IsDnsDown (_isConnected && !_isDnsListening) dispare una falsa alarma al conectar.
                IsWfpActive = status.IsWfpActive;
                IsSimulationMode = status.IsSimulationMode;
                IsDnsListening = status.IsDnsListening;
                IsSniProxyActive = status.IsSniProxyActive;
                SniInspectionEnabled = status.SniInspectionEnabled;
                SniAllowedConnections = status.SniAllowedConnections;
                SniBlockedConnections = status.SniBlockedConnections;
                IsNrptApplied = status.IsNrptApplied;
                FailClosed = status.FailClosed;
                LearningMode = status.LearningMode;
                IsPasswordConfigured = status.IsPasswordConfigured;
                ActiveDynamicRulesCount = status.ActiveDynamicRulesCount;
                TotalQueries = status.TotalQueries;
                AllowedQueries = status.AllowedQueries;
                BlockedQueries = status.BlockedQueries;
                WhitelistPatternsCount = status.WhitelistPatternsCount;
                AllowLocalNetwork = status.AllowLocalNetwork;
                CaptivePortalActive = status.CaptivePortalActive;
                if (status.CaptivePortalActive)
                {
                    CaptivePortalRemainingSeconds = status.CaptivePortalRemainingSeconds;
                    if (!string.IsNullOrWhiteSpace(status.CaptivePortalUrl))
                    {
                        CaptivePortalUrl = status.CaptivePortalUrl;
                    }
                    int s = status.CaptivePortalRemainingSeconds;
                    CaptivePortalBannerText = $"Modo portal cautivo activo: quedan {s / 60} min {s % 60} s. " +
                        "Podés abrir la página de la red Wi-Fi. Al terminar, el filtro vuelve solo.";
                }
                else
                {
                    CaptivePortalRemainingSeconds = 0;
                    CaptivePortalUrl = null;
                    _captivePortalOutcome = null;
                }

                // Capturar si veníamos desconectados antes de levantar IsConnected = true,
                // así al reconectar sincronizamos configuraciones y extensiones si cambiaron.
                bool wasDisconnected = !IsConnected;
                IsConnected = true;

                ApplyUpdateStatus(status.UpdateStatus);

                StatusMessage = IsWfpActive
                    ? (IsSimulationMode ? "Modo Simulación Activo (Sin Elevación)" : "Filtro WFP Activo — Navegación Protegida")
                    : "Servicio conectado (Filtro en espera)";

                // Actualizar recientes solo si la consulta IPC fue exitosa (evita vaciar la lista en fallos transitorios)
                var (recentOk, blockedList, _) = await _client.GetRecentBlockedDetailedAsync();
                if (recentOk)
                {
                    SyncRecentBlocked(blockedList);
                }

                // Estado del modo de prueba
                await RefreshTrialAsync();

                // Cargar configuración si la lista está vacía, si reconectamos o cambió la versión del servicio
                if ((Packs.Count == 0 || wasDisconnected || versionChanged) && IsConnected)
                {
                    await ReloadConfigAsync();
                }

                if (string.Equals(ActiveTab, "Extensiones", StringComparison.Ordinal))
                {
                    RefreshRunningBrowsersState();
                }
            }
            else
            {
                // Sin servicio: consultar SCM y limpiar estados transitorios de sesión/portal/trial.
                var postProbe = WindowsServiceProbe.QueryState();
                HandleDisconnectedState(postProbe, ipcError);
                return;
            }
        }
        catch (Exception ex)
        {
            StatusMessage = $"Error al sincronizar: {ex.Message}";
        }
        finally
        {
            IsRefreshing = false;
            try { _refreshSemaphore.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private void HandleDisconnectedState(WindowsServiceState state, string? ipcError)
    {
        _serviceState = state;
        _lastIpcError = ipcError;
        CaptivePortalActive = false;
        CaptivePortalRemainingSeconds = 0;
        CaptivePortalUrl = null;
        _captivePortalOutcome = null;
        IsTrialActive = false;
        IsTrialAwaiting = false;
        _trialPromptShown = false;
        ClearLocalSession();
        IsConnected = false;
        RaiseHeroPropertiesChanged();
        RaiseEmptyAppsPropertiesChanged();
        StatusMessage = _serviceState switch
        {
            WindowsServiceState.NotInstalled => "Servicio LockSuite no instalado (ERROR 1060)",
            WindowsServiceState.Stopped => "Servicio LockSuite detenido",
            WindowsServiceState.StartPending => "Iniciando servicio LockSuite...",
            WindowsServiceState.StopPending => "Deteniendo servicio LockSuite...",
            WindowsServiceState.AccessDenied => "Acceso denegado al consultar servicio",
            _ => "Servicio LockSuite detenido o inaccesible"
        };
    }

    private void SyncRecentBlocked(IReadOnlyList<BlockedDomainEvent> latest)
    {
        if (latest.Count == 0)
        {
            if (RecentBlocked.Count > 0)
            {
                RecentBlocked.Clear();
                OnPropertyChanged(nameof(HasRecentBlocked));
            }
            return;
        }

        if (RecentBlocked.Count == latest.Count)
        {
            bool identical = true;
            for (int i = 0; i < latest.Count; i++)
            {
                if (!SameBlockedEvent(RecentBlocked[i], latest[i]))
                {
                    identical = false;
                    break;
                }
            }
            if (identical) return;
        }

        for (int i = 0; i < latest.Count; i++)
        {
            var item = latest[i];
            if (i < RecentBlocked.Count)
            {
                if (SameBlockedEvent(RecentBlocked[i], item)) continue;

                if (i + 1 < RecentBlocked.Count && SameBlockedEvent(RecentBlocked[i + 1], item))
                {
                    RecentBlocked.RemoveAt(i);
                }
                else if (RecentBlocked.Count < latest.Count && SameBlockedEvent(RecentBlocked[i], latest[i + 1]))
                {
                    RecentBlocked.Insert(i, item);
                }
                else
                {
                    RecentBlocked[i] = item;
                }
            }
            else
            {
                RecentBlocked.Add(item);
            }
        }

        while (RecentBlocked.Count > latest.Count)
        {
            RecentBlocked.RemoveAt(RecentBlocked.Count - 1);
        }

        OnPropertyChanged(nameof(HasRecentBlocked));
    }

    private static bool SameBlockedEvent(BlockedDomainEvent a, BlockedDomainEvent b)
        => a.Count == b.Count
        && a.Timestamp == b.Timestamp
        && string.Equals(a.Domain, b.Domain, StringComparison.OrdinalIgnoreCase)
        && string.Equals(a.ClientIp, b.ClientIp, StringComparison.Ordinal);

    private async Task RefreshTrialAsync()
    {
        var trial = await _client.GetTrialStatusAsync();
        if (trial == null || !trial.Enabled)
        {
            IsTrialActive = false;
            IsTrialAwaiting = false;
            _trialPromptShown = false;
            return;
        }

        TrialRequireTutorToRemove = trial.RequireTutorToRemove;

        if (trial.State == "Active")
        {
            IsTrialActive = true;
            IsTrialAwaiting = false;
            _trialPromptShown = false;
            int total = trial.RemainingSeconds;
            int h = total / 3600;
            int m = (total % 3600) / 60;
            TrialBannerText = $"Modo de prueba: quedan {h} h {m} min. Al terminar se te preguntará si conservar LockSuite o quitarlo.";
        }
        else if (trial.State == "AwaitingDecision")
        {
            IsTrialActive = false;
            IsTrialAwaiting = true;
            TrialBannerText = "El período de prueba terminó. Elegí si conservar LockSuite de forma permanente o quitarlo.";
            if (!_trialPromptShown)
            {
                _trialPromptShown = true;
                TrialAwaitingDecision?.Invoke();
            }
        }
        else
        {
            // None / Kept / Removing
            IsTrialActive = false;
            IsTrialAwaiting = false;
        }
    }

    public async Task ReloadConfigAsync()
    {
        var config = await _client.GetConfigAsync();
        if (config == null) return;

        var existingByKey = new Dictionary<string, PackViewModel>(StringComparer.OrdinalIgnoreCase);
        foreach (var existing in Packs)
        {
            existingByKey.TryAdd(GetPackKey(existing.Id, existing.Name, existing.Blocks), existing);
        }

        var updatedPacks = new List<PackViewModel>();
        foreach (var p in config.Packs ?? new List<DomainPack>())
        {
            if (p is null) continue;
            string key = GetPackKey(p.Id, p.Name, p.Blocks);
            if (existingByKey.TryGetValue(key, out var existing))
            {
                existing.SyncFrom(p);
                updatedPacks.Add(existing);
            }
            else
            {
                updatedPacks.Add(PackViewModel.FromModel(p));
            }
        }

        Packs.Clear();
        foreach (var vm in updatedPacks)
        {
            Packs.Add(vm);
        }

        ServicePacks.Clear();
        // Tarjetas de servicios: en el orden del catalogo de presets.
        foreach (var def in Presets.Catalog.Where(d => d.IsService))
        {
            var vm = Packs.FirstOrDefault(p => string.Equals(p.Id, def.Id, StringComparison.OrdinalIgnoreCase));
            if (vm != null) ServicePacks.Add(vm);
        }

        ApplyPackFilter();
        RebuildUserShortcuts();
        SyncExtensionsFromConfig(config.EnabledExtensions);
    }

    private void SyncExtensionsFromConfig(IEnumerable<string>? enabledIds)
    {
        var enabledSet = new HashSet<string>(
            ExtensionsCatalog.NormalizeEnabledIds(enabledIds ?? ExtensionsCatalog.DefaultEnabledIds()),
            StringComparer.OrdinalIgnoreCase);

        if (Extensions.Count == 0)
        {
            foreach (var item in ExtensionItemViewModel.BuildList(enabledSet))
            {
                Extensions.Add(item);
            }
        }
        else
        {
            foreach (var item in Extensions)
            {
                item.Enabled = enabledSet.Contains(item.Id);
            }
        }

        OnPropertyChanged(nameof(ExtensionsSummaryText));
        ApplyExtensionFilter();
    }

    public void ApplyExtensionFilter()
    {
        string q = _extensionSearchQuery.Trim();
        FilteredExtensions.Clear();
        foreach (var item in Extensions)
        {
            if (item.MatchesFilter(q))
            {
                FilteredExtensions.Add(item);
            }
        }
        OnPropertyChanged(nameof(HasAnyFilteredExtensions));
    }

    public void RefreshRunningBrowsersState()
    {
        _runningBrowsers = BrowserProcessHelper.GetRunningBrowsers();
        OnPropertyChanged(nameof(HasRunningBrowsers));
        OnPropertyChanged(nameof(HasRunningChromiumPolicyBrowser));
        OnPropertyChanged(nameof(RunningBrowsersSummaryText));
    }

    public async Task<(bool Success, SetBrowserExtensionResultDto? Result, string? Error)> ToggleBrowserExtensionAsync(
        ExtensionItemViewModel item)
    {
        if (item == null) return (false, null, "Extensión inválida.");
        if (item.IsBusy) return (false, null, "Operación en curso.");
        if (!IsConnected)
        {
            item.LastFeedbackIsWarning = true;
            item.LastFeedback = "LockSuite no está conectado con el servicio. Verificá que LockSuiteService esté en ejecución.";
            return (false, null, item.LastFeedback);
        }

        bool targetState = !item.Enabled;
        item.IsBusy = true;
        item.LastFeedback = null;
        item.LastFeedbackIsWarning = false;
        try
        {
            var (ok, result, err) = await _client.SetBrowserExtensionAsync(item.Id, targetState);
            if (!ok)
            {
                item.LastFeedbackIsWarning = true;
                item.LastFeedback = err ?? "No se pudo actualizar la política del navegador.";
                return (false, null, item.LastFeedback);
            }

            if (result?.EnabledExtensions != null)
            {
                SyncExtensionsFromConfig(result.EnabledExtensions);
            }
            else
            {
                item.Enabled = targetState;
                OnPropertyChanged(nameof(ExtensionsSummaryText));
            }

            RefreshRunningBrowsersState();

            if (!string.IsNullOrWhiteSpace(result?.Warning))
            {
                item.LastFeedbackIsWarning = true;
                item.LastFeedback = result!.Warning;
            }
            else
            {
                var compatRunning = _runningBrowsers
                    .Where(b => IsBrowserCompatibleWithExtension(item.Definition, b.Key))
                    .ToList();
                bool onlyEdgeRunning = targetState
                    && !item.Definition.SupportsEdgeStore
                    && _runningBrowsers.Any(b => b.Key == "edge")
                    && !compatRunning.Any(b => b.Key is "chrome" or "brave");

                if (onlyEdgeRunning)
                {
                    item.LastFeedbackIsWarning = true;
                    item.LastFeedback = "Agregada para Google Chrome y Brave. Microsoft Edge doméstico no admite extensiones de Chrome Web Store (usá Chrome o Brave para esta extensión).";
                }
                else if (compatRunning.Count > 0)
                {
                    string names = string.Join(", ", compatRunning.Select(b => b.DisplayName));
                    item.LastFeedbackIsWarning = false;
                    item.LastFeedback = $"{(targetState ? "Agregada" : "Quitada")} correctamente. {names} sigue activo (incluso en segundo plano): tocá «Aplicar ahora (reiniciar navegadores)» arriba o recargá chrome://policy.";
                }
                else
                {
                    item.LastFeedbackIsWarning = false;
                    item.LastFeedback = targetState
                        ? "Agregada correctamente. Se instalará automáticamente la próxima vez que abras un navegador compatible."
                        : "Quitada correctamente. Se desinstalará automáticamente al abrir el navegador.";
                }
            }

            return (true, result, null);
        }
        finally
        {
            item.IsBusy = false;
        }
    }

    private static bool IsBrowserCompatibleWithExtension(BrowserExtensionDefinition def, string browserKey)
        => browserKey switch
        {
            "chrome" => def.SupportsChrome,
            "brave" => def.SupportsChrome,
            "edge" => def.SupportsEdgeStore,
            "firefox" => def.SupportsFirefox,
            _ => false
        };

    private static string GetPackKey(string? id, string name, bool blocks)
        => !string.IsNullOrWhiteSpace(id)
            ? $"id:{id.Trim()}"
            : $"custom:{(blocks ? '1' : '0')}:{name.Trim()}";

    public void RebuildUserShortcuts()
    {
        UserApps.Clear();
        CustomUserApps.Clear();

        bool allowGoogleAccounts = !IsHardBlocked("accounts.google.com") && Packs.Any(p =>
            p.Enabled && !p.Blocks &&
            p.Domains.Any(d => DomainMatcher.PatternMatches(d, "accounts.google.com")));

        bool gmailEnabled = ServicePacks.Any(sp =>
            sp.Enabled &&
            string.Equals(sp.Id, Presets.IdGmail, StringComparison.OrdinalIgnoreCase) &&
            !(Uri.TryCreate(sp.OpenUrl, UriKind.Absolute, out var gmailUri) && (IsHardBlocked(gmailUri.Host) || Presets.IsKosherBlocked(gmailUri.Host))));

        bool insertedGoogleLogin = false;

        foreach (var sp in ServicePacks)
        {
            bool openBlocked = !string.IsNullOrWhiteSpace(sp.OpenUrl)
                && Uri.TryCreate(sp.OpenUrl, UriKind.Absolute, out var spUri)
                && (IsHardBlocked(spUri.Host) || Presets.IsKosherBlocked(spUri.Host));
            sp.IsOpenUrlBlocked = openBlocked;

            if (!sp.Enabled || string.IsNullOrWhiteSpace(sp.OpenUrl) || openBlocked) continue;

            UserApps.Add(AppShortcutViewModel.FromPresetPack(sp));

            if (!insertedGoogleLogin &&
                allowGoogleAccounts &&
                string.Equals(sp.Id, Presets.IdGmail, StringComparison.OrdinalIgnoreCase))
            {
                UserApps.Add(AppShortcutViewModel.GoogleAccountLoginShortcut(gmailEnabled));
                insertedGoogleLogin = true;
            }
        }

        if (!insertedGoogleLogin && allowGoogleAccounts)
        {
            UserApps.Insert(0, AppShortcutViewModel.GoogleAccountLoginShortcut(gmailEnabled));
        }

        // Otros sitios web agregados por el tutor (fuera del catálogo)
        var knownHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "accounts.google.com" };
        foreach (var app in UserApps)
        {
            if (Uri.TryCreate(app.Url, UriKind.Absolute, out var u))
            {
                knownHosts.Add(u.Host);
            }
        }

        foreach (var pack in Packs.Where(p => !p.BuiltIn && !p.Blocks && p.Enabled))
        {
            foreach (var raw in pack.Domains)
            {
                string pat = DomainMatcher.Normalize(raw);
                if (string.IsNullOrWhiteSpace(pat) || pat.Contains('*')) continue;

                string host = pat.StartsWith('=') || pat.StartsWith('.') ? pat[1..] : pat;
                if (!DomainMatcher.IsValidPattern(host)) continue;
                if (Presets.LooksLikeCertificateInfrastructure(host)) continue;
                if (IsHardBlocked(host)) continue;
                if (!knownHosts.Add(host)) continue;

                CustomUserApps.Add(AppShortcutViewModel.FromCustomDomain(host, pack.Name));
            }
        }

        OnPropertyChanged(nameof(GoogleAccountTipText));
        ApplyUserAppFilter();
    }

    public void ApplyUserAppFilter()
    {
        string q = _userSearchQuery.Trim();

        FilteredUserApps.Clear();
        foreach (var app in UserApps)
        {
            if (string.IsNullOrEmpty(q) ||
                app.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                app.Subtitle.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                app.Url.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                FilteredUserApps.Add(app);
            }
        }

        FilteredCustomUserApps.Clear();
        foreach (var app in CustomUserApps)
        {
            if (string.IsNullOrEmpty(q) ||
                app.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                app.Subtitle.Contains(q, StringComparison.OrdinalIgnoreCase))
            {
                FilteredCustomUserApps.Add(app);
            }
        }

        OnPropertyChanged(nameof(HasGoogleAccountShortcut));
        OnPropertyChanged(nameof(HasAnyUserApps));
        OnPropertyChanged(nameof(HasCustomUserApps));
        RaiseEmptyAppsPropertiesChanged();
    }

    public void ApplyPackFilter()
    {
        string q = _searchQuery.Trim();
        IEnumerable<PackViewModel> matches = string.IsNullOrEmpty(q)
            ? Packs
            : Packs.Where(p =>
                p.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                p.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                p.Domains.Any(d => d.Contains(q, StringComparison.OrdinalIgnoreCase)));

        FilteredPacks.Clear();
        foreach (var pack in matches)
        {
            FilteredPacks.Add(pack);
        }

        OnPropertyChanged(nameof(HasFilteredPacks));
    }

    /// <summary>
    /// True si el host esta en un paquete de bloqueo activo (p. ej. el buscador de Google o Gemini):
    /// agregarlo a la lista blanca no lo habilitaria.
    /// </summary>
    public bool IsHardBlocked(string host)
    {
        var blockPatterns = Packs.Where(p => p.Blocks && p.Enabled).SelectMany(p => p.Domains);
        return DomainMatcher.MatchesAny(blockPatterns, host);
    }

    /// <summary>Paquetes del tutor (no de fabrica ni de bloqueo) para el dialogo "Agregar dominio".</summary>
    public List<string> CustomPackNames()
    {
        var names = Packs.Where(p => !p.BuiltIn && !p.Blocks).Select(p => p.Name).ToList();
        if (!names.Any(n => string.Equals(n, Presets.CustomPackName, StringComparison.OrdinalIgnoreCase)))
        {
            names.Insert(0, Presets.CustomPackName);
        }
        return names;
    }

    /// <summary>Nombres reservados (paquetes de fábrica o de bloqueo) que no pueden elegirse al permitir un dominio.</summary>
    public IEnumerable<string> ReservedPackNames()
        => Packs.Where(p => p.BuiltIn || p.Blocks).Select(p => p.Name);

    public bool HasValidLocalSession()
    {
        if (!IsAuthenticated || string.IsNullOrEmpty(_sessionToken)) return false;
        if (DateTimeOffset.UtcNow >= _sessionExpiresAtUtc)
        {
            ClearLocalSession();
            return false;
        }
        return true;
    }

    public async Task<(bool Success, string? Error)> AuthenticateTutorAsync(string password)
    {
        var (success, token, error) = await _client.AuthenticateAsync(password);
        if (success && !string.IsNullOrEmpty(token))
        {
            _sessionToken = token;
            _sessionExpiresAtUtc = DateTimeOffset.UtcNow.Add(AdminSessionTimeout);
            IsAuthenticated = true;
            return (true, null);
        }
        return (false, error);
    }

    public void ClearLocalSession()
    {
        _sessionToken = null;
        _sessionExpiresAtUtc = DateTimeOffset.MinValue;
        IsAuthenticated = false;
    }

    public void LockTutor()
    {
        ClearLocalSession();
    }

    public async Task LockTutorAsync()
    {
        string? token = _sessionToken;
        ClearLocalSession();
        if (!string.IsNullOrEmpty(token))
        {
            try
            {
                await _client.LogoutAsync(token);
            }
            catch
            {
                // Best-effort: el token local ya fue limpiado.
            }
        }
    }

    private async Task<(bool Success, bool SessionExpired, string? Error)> ExecuteTutorMutationAsync(
        Func<string, Task<(bool Success, bool Unauthorized, string? Error)>> action,
        Func<Task>? onSuccess = null)
    {
        if (!HasValidLocalSession())
        {
            ClearLocalSession();
            return (false, true, "Sesión no autenticada o expirada.");
        }

        var (success, unauthorized, error) = await action(_sessionToken!);
        if (unauthorized)
        {
            ClearLocalSession();
            return (false, true, error ?? "La sesión del tutor expiró. Volvé a autenticarte.");
        }

        if (success)
        {
            _sessionExpiresAtUtc = DateTimeOffset.UtcNow.Add(AdminSessionTimeout);
            if (onSuccess != null) await onSuccess();
            return (true, false, null);
        }

        return (false, false, error);
    }

    public Task<(bool Success, bool SessionExpired, string? Error)> TogglePackDetailedAsync(PackViewModel pack)
        => ExecuteTutorMutationAsync(
            token => _client.TogglePackDetailedAsync(pack.Name, pack.Enabled, token),
            async () =>
            {
                RebuildUserShortcuts();
                await RefreshDataAsync();
            });

    public Task<(bool Success, bool SessionExpired, string? Error)> AddDomainDetailedAsync(string domain, string? packName)
        => ExecuteTutorMutationAsync(
            token => _client.AddDomainDetailedAsync(domain, packName, token),
            async () =>
            {
                await ReloadConfigAsync();
                await RefreshDataAsync();
            });

    public Task<(bool Success, bool SessionExpired, string? Error)> RemoveDomainDetailedAsync(string domain)
        => ExecuteTutorMutationAsync(
            token => _client.RemoveDomainDetailedAsync(domain, token),
            async () =>
            {
                await ReloadConfigAsync();
                await RefreshDataAsync();
            });

    public Task<(bool Success, bool SessionExpired, string? Error)> ClearRecentBlockedDetailedAsync()
        => ExecuteTutorMutationAsync(
            token => _client.ClearRecentBlockedDetailedAsync(token),
            () =>
            {
                RecentBlocked.Clear();
                OnPropertyChanged(nameof(HasRecentBlocked));
                return Task.CompletedTask;
            });

    public Task<(bool Success, bool SessionExpired, string? Error)> SetLearningModeDetailedAsync(bool enabled)
        => ExecuteTutorMutationAsync(
            token => _client.SetLearningModeDetailedAsync(enabled, token),
            () => RefreshDataAsync(force: true));

    public Task<(bool Success, bool SessionExpired, string? Error)> SetAllowLocalNetworkDetailedAsync(bool enabled)
        => ExecuteTutorMutationAsync(
            token => _client.SetAllowLocalNetworkDetailedAsync(enabled, token),
            () => RefreshDataAsync(force: true));

    public Task<(bool Success, bool SessionExpired, string? Error)> SetSniInspectionDetailedAsync(bool enabled)
        => ExecuteTutorMutationAsync(
            token => _client.SetSniInspectionDetailedAsync(enabled, token),
            () => RefreshDataAsync(force: true));

    public async Task<(bool Success, string? PortalUrl, string? Outcome, string? Error)> StartCaptivePortalForUserAsync(int minutes = 5)
    {
        IsStartingCaptivePortal = true;
        try
        {
            var (ok, dto, err) = await _client.StartCaptivePortalWithInfoAsync(minutes, _sessionToken);
            if (ok)
            {
                _captivePortalOutcome = dto?.Outcome;
                if (!string.IsNullOrWhiteSpace(dto?.PortalUrl))
                {
                    CaptivePortalUrl = dto.PortalUrl;
                }
                await RefreshDataAsync(force: true);
                return (true, CaptivePortalUrl ?? dto?.PortalUrl, dto?.Outcome, null);
            }
            return (false, null, null, err ?? "No se pudo activar el portal cautivo.");
        }
        finally
        {
            IsStartingCaptivePortal = false;
        }
    }

    public async Task<(bool Success, string? Error)> EndCaptivePortalForUserAsync()
    {
        var (_, _, err) = await _client.EndCaptivePortalDetailedAsync(_sessionToken);
        await RefreshDataAsync(force: true);
        return (err == null, err);
    }

    public Task<(bool Success, bool SessionExpired, string? Error)> AddCustomBlockedDomainDetailedAsync(string domain)
    {
        string normalized = DomainMatcher.Normalize(domain);
        if (!DomainMatcher.IsValidPattern(normalized))
        {
            return Task.FromResult<(bool, bool, string?)>((false, false, $"El patrón '{domain}' no es válido."));
        }

        return ExecuteTutorMutationAsync(
            token => _client.AddBlockedDomainDetailedAsync(normalized, token),
            async () =>
            {
                await ReloadConfigAsync();
                await RefreshDataAsync(force: true);
            });
    }

    public async Task<string> ExportDomainsBackupAsync()
    {
        var cfg = await _client.GetConfigAsync();
        if (cfg == null)
        {
            throw new InvalidOperationException("No se pudo obtener la configuración actual del servicio. Verificá que LockSuiteService esté conectado.");
        }
        return DomainBackupText.Export(cfg);
    }

    public async Task<(bool Success, bool SessionExpired, DomainBackupImportResult? Result, string? Error)> ImportDomainsBackupAsync(
        string fileContent,
        bool replaceCustomInSimpleMode = false)
    {
        var currentCfg = await _client.GetConfigAsync();
        if (currentCfg == null)
        {
            return (false, false, null, "No se pudo obtener la configuración actual del servicio para importar el archivo.");
        }

        var importResult = DomainBackupText.Import(fileContent, currentCfg, replaceCustomInSimpleMode);
        if (!importResult.Success || importResult.Config == null)
        {
            return (false, false, importResult, importResult.ErrorMessage ?? "No se pudo leer el archivo de dominios.");
        }

        var (ok, expired, err) = await ExecuteTutorMutationAsync(
            token => _client.SaveConfigDetailedAsync(importResult.Config, token),
            async () =>
            {
                await ReloadConfigAsync();
                await RefreshDataAsync(force: true);
            });

        return (ok, expired, importResult, err);
    }

    public Task<(bool Success, bool SessionExpired, string? Error)> StartCaptivePortalDetailedAsync(int minutes)
        => ExecuteTutorMutationAsync(
            token => _client.StartCaptivePortalDetailedAsync(minutes, token),
            RefreshDataAsync);

    public Task<(bool Success, bool SessionExpired, string? Error)> EndCaptivePortalDetailedAsync()
        => ExecuteTutorMutationAsync(
            token => _client.EndCaptivePortalDetailedAsync(token),
            RefreshDataAsync);

    public async Task<bool> TogglePackAsync(PackViewModel pack)
        => (await TogglePackDetailedAsync(pack)).Success;

    public async Task<bool> AddDomainAsync(string domain, string? packName)
        => (await AddDomainDetailedAsync(domain, packName)).Success;

    public async Task<bool> RemoveDomainAsync(string domain)
        => (await RemoveDomainDetailedAsync(domain)).Success;

    public async Task<bool> ClearRecentBlockedAsync()
        => (await ClearRecentBlockedDetailedAsync()).Success;

    public async Task<bool> SetLearningModeAsync(bool enabled)
        => (await SetLearningModeDetailedAsync(enabled)).Success;

    public async Task<bool> SetAllowLocalNetworkAsync(bool enabled)
        => (await SetAllowLocalNetworkDetailedAsync(enabled)).Success;

    public async Task<(bool Success, string? Error)> StartCaptivePortalAsync(int minutes)
    {
        var r = await StartCaptivePortalDetailedAsync(minutes);
        return (r.Success, r.Error);
    }

    public async Task<bool> EndCaptivePortalAsync()
        => (await EndCaptivePortalDetailedAsync()).Success;

    public async Task<(bool Success, string? Error)> SetInitialPasswordAsync(string password)
    {
        return await _client.SetInitialPasswordAsync(password);
    }

    public async Task<(bool Success, bool SessionExpired, string? Error)> ChangePasswordDetailedAsync(string oldPassword, string newPassword)
    {
        if (!HasValidLocalSession())
        {
            ClearLocalSession();
            return (false, true, "Sesión no autenticada o expirada.");
        }

        var (success, unauthorized, error) = await _client.ChangePasswordDetailedAsync(oldPassword, newPassword, _sessionToken);
        if (unauthorized)
        {
            ClearLocalSession();
            return (false, true, error ?? "La sesión del tutor expiró. Volvé a autenticarte.");
        }

        if (success)
        {
            var reauth = await AuthenticateTutorAsync(newPassword);
            if (!reauth.Success)
            {
                ClearLocalSession();
            }
            return (true, false, null);
        }

        return (false, false, error);
    }

    public async Task<(bool Success, string? Error)> ChangePasswordAsync(string oldPassword, string newPassword)
    {
        var res = await ChangePasswordDetailedAsync(oldPassword, newPassword);
        return (res.Success, res.Error);
    }

    public async Task<(bool Success, bool SessionExpired, string? Output, string? Error)> RunWfpTestDetailedAsync()
    {
        if (!HasValidLocalSession())
        {
            ClearLocalSession();
            return (false, true, null, "Sesión no autenticada o expirada.");
        }

        var (success, unauthorized, output, error) = await _client.TestWfpDetailedAsync(_sessionToken);
        if (unauthorized)
        {
            ClearLocalSession();
            return (false, true, null, error ?? "La sesión del tutor expiró. Volvé a autenticarte.");
        }

        if (success)
        {
            _sessionExpiresAtUtc = DateTimeOffset.UtcNow.Add(AdminSessionTimeout);
            return (true, false, output ?? "Test iniciado", null);
        }

        return (false, false, null, error);
    }

    public async Task<string> RunWfpTestAsync()
    {
        var res = await RunWfpTestDetailedAsync();
        return res.Success ? (res.Output ?? "Test iniciado") : (res.Error ?? "Error");
    }

    /// <summary>Decisión del usuario al terminar la prueba. Para "quitar" con tutorlock, pasar el token.</summary>
    public async Task<(bool Success, bool SessionExpired, string? Error)> DecideTrialDetailedAsync(bool keep, string? token)
    {
        var (success, unauthorized, error) = await _client.DecideTrialDetailedAsync(keep, token);
        if (unauthorized)
        {
            if (!string.IsNullOrEmpty(token)) ClearLocalSession();
            return (false, true, error ?? "Autorización requerida o sesión expirada.");
        }
        if (success)
        {
            await RefreshTrialAsync();
            return (true, false, null);
        }
        return (false, false, error);
    }

    /// <summary>Decisión del usuario al terminar la prueba. Para "quitar" con tutorlock, pasar el token.</summary>
    public async Task<(bool Success, string? Error)> DecideTrialAsync(bool keep, string? token)
    {
        var res = await DecideTrialDetailedAsync(keep, token);
        return (res.Success, res.Error);
    }

    public async Task<(bool Success, UpdateStatusDto? Status, string? Error)> TriggerUpdateCheckAsync()
    {
        if (!IsConnected)
        {
            return (false, _updateStatus, "Sin conexión con el servicio LockSuite.");
        }
        if (IsUpdateBusy)
        {
            return (false, _updateStatus, "Ya hay una comprobación o actualización en curso.");
        }

        _isTriggeringUpdateCheck = true;
        RaiseUpdatePropertiesChanged();
        try
        {
            var (ok, dto, err) = await _client.TriggerUpdateCheckAsync(timeoutMs: 5000);
            if (ok)
            {
                if (dto != null)
                {
                    ApplyUpdateStatus(dto);
                }
                await RefreshDataAsync(force: true);
                return (true, dto ?? _updateStatus, null);
            }

            ApplyUpdateStatus(new UpdateStatusDto
            {
                State = "Failed",
                CurrentVersion = NormalizeVersionString(_serviceVersion) ?? OwnAppVersion,
                LastCheckUtc = DateTimeOffset.UtcNow,
                LastError = err ?? "No se pudo comprobar si hay actualizaciones.",
                CanRetryNow = true
            });
            return (false, _updateStatus, err);
        }
        finally
        {
            _isTriggeringUpdateCheck = false;
            RaiseUpdatePropertiesChanged();
        }
    }

    private void ApplyUpdateStatus(UpdateStatusDto? dto)
    {
        _updateStatus = dto;
        RaiseUpdatePropertiesChanged();

        var desiredInterval = IsUpdateBusy ? TimeSpan.FromSeconds(1) : TimeSpan.FromSeconds(3);
        if (_refreshTimer.Interval != desiredInterval)
        {
            _refreshTimer.Interval = desiredInterval;
        }

        if (dto != null
            && string.Equals(dto.State, "Installing", StringComparison.OrdinalIgnoreCase)
            && !_updateInstallRelaunchTriggered)
        {
            _updateInstallRelaunchTriggered = true;
            UpdateInstallingDetected?.Invoke(dto);
        }
    }

    private void RaiseUpdatePropertiesChanged()
    {
        OnPropertyChanged(nameof(UpdateState));
        OnPropertyChanged(nameof(UpdateStatusSummary));
        OnPropertyChanged(nameof(UpdateErrorText));
        OnPropertyChanged(nameof(HasUpdateError));
        OnPropertyChanged(nameof(UpdateLastCheckText));
        OnPropertyChanged(nameof(IsUpdateBusy));
        OnPropertyChanged(nameof(IsUpdateInstalling));
        OnPropertyChanged(nameof(IsUpdateFailed));
        OnPropertyChanged(nameof(HasUpdateAvailable));
        OnPropertyChanged(nameof(CanCheckForUpdates));
        OnPropertyChanged(nameof(UpdateInstallBannerText));
        OnPropertyChanged(nameof(UpdateProgressBannerText));
        OnPropertyChanged(nameof(TrayTooltipText));
    }

    public string GetClientAppVersion() => OwnAppVersion;

    private static string ResolveOwnAppVersion()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            var infoAttr = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>();
            if (!string.IsNullOrWhiteSpace(infoAttr?.InformationalVersion))
            {
                string raw = infoAttr.InformationalVersion.Trim();
                int plus = raw.IndexOf('+');
                if (plus > 0) raw = raw[..plus];
                string? norm = NormalizeVersionString(raw);
                if (!string.IsNullOrWhiteSpace(norm)) return norm;
            }

            string? path = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(path)) path = asm.Location;
            if (!string.IsNullOrWhiteSpace(path) && System.IO.File.Exists(path))
            {
                var fvi = FileVersionInfo.GetVersionInfo(path);
                if (!string.IsNullOrWhiteSpace(fvi.ProductVersion))
                {
                    string pv = fvi.ProductVersion.Trim();
                    int plus = pv.IndexOf('+');
                    if (plus > 0) pv = pv[..plus];
                    string? norm = NormalizeVersionString(pv);
                    if (!string.IsNullOrWhiteSpace(norm)) return norm;
                }
                if (fvi.FileMajorPart > 0 || fvi.FileMinorPart > 0 || fvi.FileBuildPart > 0)
                {
                    return $"{fvi.FileMajorPart}.{fvi.FileMinorPart}.{fvi.FileBuildPart}";
                }
            }

            var ver = asm.GetName().Version;
            if (ver != null)
            {
                return $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}";
            }
        }
        catch
        {
            // Fallback seguro si no se puede leer la metadata de versión.
        }
        return "0.0.0";
    }

    private static string? NormalizeVersionString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        string trimmed = raw.Trim().TrimStart('v', 'V');
        return string.IsNullOrWhiteSpace(trimmed) ? null : trimmed;
    }

    private static bool VersionsEqual(string? a, string? b)
    {
        string? na = NormalizeVersionString(a);
        string? nb = NormalizeVersionString(b);
        if (na == null || nb == null) return false;
        if (Version.TryParse(na, out var va) && Version.TryParse(nb, out var vb))
        {
            return va.Major == vb.Major && va.Minor == vb.Minor
                && Math.Max(0, va.Build) == Math.Max(0, vb.Build);
        }
        return string.Equals(na, nb, StringComparison.OrdinalIgnoreCase);
    }

    public string BuildClientDiagnosticsSummary()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"UI Version: {GetClientAppVersion()}");
        sb.AppendLine($"Service Version: {_serviceVersion ?? "(desconocida)"}");
        sb.AppendLine($"SCM Service State: {_serviceState}");
        sb.AppendLine($"Connected: {IsConnected} | ActiveTab: {ActiveTab}");
        sb.AppendLine($"StatusMessage: {StatusMessage}");
        if (!string.IsNullOrWhiteSpace(_lastIpcError))
        {
            sb.AppendLine($"LastIpcError: {_lastIpcError}");
        }
        sb.AppendLine($"WFP: {IsWfpActive} | Simulation: {IsSimulationMode} | DNS: {IsDnsListening} | NRPT: {IsNrptApplied}");
        sb.AppendLine($"SNI Enabled: {SniInspectionEnabled} | SNI Active: {IsSniProxyActive} (OK={SniAllowedConnections}, Block={SniBlockedConnections})");
        sb.AppendLine($"CaptivePortal: {CaptivePortalActive} | AllowLocalNetwork: {AllowLocalNetwork} | LearningMode: {LearningMode}");
        sb.AppendLine($"RecentBlocked cached: {RecentBlocked.Count}");
        return sb.ToString();
    }

    public Task<(bool Success, FeedbackResultDto? Result, string? Error)> SendFeedbackAsync(FeedbackRequestDto request)
        => _client.SendFeedbackAsync(request);
}
