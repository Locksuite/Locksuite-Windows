using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using LockSuite.Core;
using LockSuite.UI.Helpers;
using LockSuite.UI.ViewModels;
using LockSuite.UI.Views;

namespace LockSuite.UI;

public partial class MainWindow : Window
{
    private const string DefaultCaptivePortalUrl = "http://www.msftconnecttest.com/redirect";
    private static readonly SolidColorBrush GearActiveBrush = new((Color)ColorConverter.ConvertFromString("#D3E3FD"));

    private MainViewModel ViewModel => (MainViewModel)DataContext;
    private TrayIconHelper? _trayIcon;
    private readonly System.Windows.Threading.DispatcherTimer _dnsDownNotifyTimer;
    private bool _dnsDownNotified;
    private bool _trialHandling;
    private bool _explicitExit;
    private bool _isSessionEnding;
    private bool _closeToTrayNotified;
    private bool _isMutating;
    private bool _relaunchInitiated;

    public MainWindow()
    {
        InitializeComponent();
        _dnsDownNotifyTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(4)
        };
        _dnsDownNotifyTimer.Tick += (_, _) =>
        {
            _dnsDownNotifyTimer.Stop();
            if (ViewModel.IsDnsDown && !_dnsDownNotified)
            {
                _dnsDownNotified = true;
                _trayIcon?.ShowNotification(
                    "Resolutor DNS detenido",
                    "El puerto 53 está ocupado por otro programa. La red sigue bloqueada hasta resolverlo.",
                    isWarning: true);
            }
        };
        Loaded += OnWindowLoaded;
    }

    private void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        if (_trayIcon == null)
        {
            _trayIcon = new TrayIconHelper(RestoreFromTray, ExitFromTray, OpenFeedbackFromTray);
            _trayIcon.UpdateStatusTooltip(ViewModel.TrayTooltipText);
        }

        ViewModel.TrialAwaitingDecision += OnTrialAwaiting;
        ViewModel.UpdateInstallingDetected += OnUpdateInstallingDetected;
        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        ShowUserSection("Inicio");

        ViewModel.Start();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_explicitExit && !_isSessionEnding)
        {
            e.Cancel = true;
            Hide();
            if (!_closeToTrayNotified)
            {
                _closeToTrayNotified = true;
                _trayIcon?.ShowNotification(
                    "LockSuite sigue protegiendo el equipo",
                    "La ventana se ocultó en la bandeja del sistema (junto al reloj). Hacé clic en el ícono para volver a abrirla.");
            }
            return;
        }

        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        _dnsDownNotifyTimer.Stop();
        ViewModel.TrialAwaitingDecision -= OnTrialAwaiting;
        ViewModel.UpdateInstallingDetected -= OnUpdateInstallingDetected;
        ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
        ViewModel.Dispose();
        _trayIcon?.Dispose();
        _trayIcon = null;
        base.OnClosed(e);
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if (e.Key == Key.F && Keyboard.Modifiers == ModifierKeys.Control)
        {
            if (ViewInicio.IsVisible && TxtUserSearch.IsVisible)
            {
                TxtUserSearch.Focus();
                TxtUserSearch.SelectAll();
                e.Handled = true;
                return;
            }
            if (ViewExtensiones.IsVisible && TxtExtensionSearch.IsVisible)
            {
                TxtExtensionSearch.Focus();
                TxtExtensionSearch.SelectAll();
                e.Handled = true;
                return;
            }
            if (ViewAdmin.IsVisible && AdminViewLista.IsVisible && TxtPackSearch.IsVisible)
            {
                TxtPackSearch.Focus();
                TxtPackSearch.SelectAll();
                e.Handled = true;
                return;
            }
        }

        base.OnPreviewKeyDown(e);
    }

    public void NotifySessionEnding()
    {
        _isSessionEnding = true;
    }

    public void BringToFrontFromSignal()
    {
        RestoreFromTray();
    }

    private void EnsureWindowVisibleForDialog()
    {
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    private void RestoreFromTray()
    {
        Dispatcher.Invoke(EnsureWindowVisibleForDialog);
    }

    private void ExitFromTray()
    {
        Dispatcher.Invoke(() =>
        {
            _explicitExit = true;
            Application.Current.Shutdown();
        });
    }

    private void OnUpdateInstallingDetected(UpdateStatusDto? status)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (_relaunchInitiated) return;
            _relaunchInitiated = true;

            try
            {
                string? uiExe = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(uiExe))
                {
                    uiExe = Path.Combine(AppContext.BaseDirectory, "LockSuite.UI.exe");
                }
                LaunchDetachedRelaunchWatcher(uiExe);
            }
            catch (Exception ex)
            {
                App.LogUiException("LaunchDetachedRelaunchWatcher", ex);
            }

            _explicitExit = true;
            Application.Current.Shutdown();
        });
    }

    private static void LaunchDetachedRelaunchWatcher(string uiExePath)
    {
        if (string.IsNullOrWhiteSpace(uiExePath)) return;

        string escapedPath = uiExePath.Replace("'", "''");
        string script =
            $"$ui = '{escapedPath}'; " +
            "$deadline = [DateTime]::UtcNow.AddSeconds(180); " +
            "$phase1Limit = [DateTime]::UtcNow.AddSeconds(45); " +
            "$sawTransition = $false; " +
            "while ([DateTime]::UtcNow -lt $phase1Limit) { " +
            "  $setup = Get-Process -Name 'LockSuiteSetup*' -ErrorAction SilentlyContinue; " +
            "  $svc = Get-Service -Name 'LockSuiteService' -ErrorAction SilentlyContinue; " +
            "  if ($setup -or $null -eq $svc -or $svc.Status -ne 'Running') { $sawTransition = $true; break }; " +
            "  Start-Sleep -Milliseconds 300; " +
            "}; " +
            "if (-not $sawTransition) { Start-Sleep -Seconds 2 }; " +
            "while ([DateTime]::UtcNow -lt $deadline) { " +
            "  $setup = Get-Process -Name 'LockSuiteSetup*' -ErrorAction SilentlyContinue; " +
            "  $svc = Get-Service -Name 'LockSuiteService' -ErrorAction SilentlyContinue; " +
            "  if (-not $setup -and $svc -and $svc.Status -eq 'Running' -and (Test-Path -LiteralPath $ui)) { " +
            "    Start-Sleep -Milliseconds 600; " +
            "    if (-not (Get-Process -Name 'LockSuite.UI' -ErrorAction SilentlyContinue)) { " +
            "      Start-Process -FilePath $ui; " +
            "    }; " +
            "    exit 0; " +
            "  }; " +
            "  Start-Sleep -Milliseconds 750; " +
            "}";

        string psExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(psExe)) psExe = "powershell.exe";

        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));

        var psi = new ProcessStartInfo
        {
            FileName = psExe,
            Arguments = $"-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand {encoded}",
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetTempPath()
        };
        Process.Start(psi);
    }

    private async Task RunSafeAsync(Func<Task> action, string context)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            App.LogUiException(context, ex);
            MessageBox.Show(this,
                $"Se produjo un error inesperado ({context}): {ex.Message}",
                "Error inesperado", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task RunMutationAsync(Func<Task> action, string context, Action? onConcurrentReject = null)
    {
        if (_isMutating)
        {
            onConcurrentReject?.Invoke();
            return;
        }

        _isMutating = true;
        try
        {
            await RunSafeAsync(action, context);
        }
        finally
        {
            _isMutating = false;
        }
    }

    private void OpenFeedbackFromTray()
    {
        Dispatcher.Invoke(() =>
        {
            EncodedFeedbackImage? preCapture = null;
            try { preCapture = FeedbackHelper.CaptureScreenForWindow(this); } catch { }

            if (!IsVisible) Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
            ShowFeedbackDialog(preCapture);
        });
    }

    private void BtnOpenFeedback_Click(object sender, RoutedEventArgs e)
    {
        EncodedFeedbackImage? preCapture = null;
        try { preCapture = FeedbackHelper.CaptureScreenForWindow(this); } catch { }
        ShowFeedbackDialog(preCapture);
    }

    private void ShowFeedbackDialog(EncodedFeedbackImage? initialScreenshot)
    {
        using (ViewModel.PauseRefresh())
        {
            var dlg = new FeedbackDialog(ViewModel, initialScreenshot) { Owner = this };
            dlg.ShowDialog();
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.IsDnsDown))
        {
            if (ViewModel.IsDnsDown)
            {
                if (!_dnsDownNotified && !_dnsDownNotifyTimer.IsEnabled)
                {
                    _dnsDownNotifyTimer.Start();
                }
            }
            else
            {
                _dnsDownNotifyTimer.Stop();
                _dnsDownNotified = false;
            }
        }
        else if (e.PropertyName == nameof(MainViewModel.TrayTooltipText))
        {
            _trayIcon?.UpdateStatusTooltip(ViewModel.TrayTooltipText);
        }
        else if (e.PropertyName == nameof(MainViewModel.IsAuthenticated))
        {
            if (!ViewModel.IsAuthenticated && ViewAdmin.Visibility == Visibility.Visible)
            {
                ShowUserSection("Inicio");
            }
        }
    }

    // ----------------- Navegación usuario vs configuración de admin -----------------

    private void ShowUserSection(string tag)
    {
        ViewInicio.Visibility = tag == "Inicio" ? Visibility.Visible : Visibility.Collapsed;
        ViewPortalCautivo.Visibility = tag == "PortalCautivo" ? Visibility.Visible : Visibility.Collapsed;
        ViewExtensiones.Visibility = tag == "Extensiones" ? Visibility.Visible : Visibility.Collapsed;
        ViewAyuda.Visibility = tag == "Ayuda" ? Visibility.Visible : Visibility.Collapsed;
        ViewAdmin.Visibility = Visibility.Collapsed;

        NavInicio.IsChecked = tag == "Inicio";
        NavPortalCautivo.IsChecked = tag == "PortalCautivo";
        NavExtensiones.IsChecked = tag == "Extensiones";
        NavAyuda.IsChecked = tag == "Ayuda";
        BtnConfigGear.Background = Brushes.Transparent;
        ViewModel.ActiveTab = tag;

        if (tag == "Extensiones")
        {
            ViewModel.RefreshRunningBrowsersState();
        }
    }

    private void ShowAdminSection()
    {
        ViewInicio.Visibility = Visibility.Collapsed;
        ViewPortalCautivo.Visibility = Visibility.Collapsed;
        ViewExtensiones.Visibility = Visibility.Collapsed;
        ViewAyuda.Visibility = Visibility.Collapsed;
        ViewAdmin.Visibility = Visibility.Visible;

        NavInicio.IsChecked = false;
        NavPortalCautivo.IsChecked = false;
        NavExtensiones.IsChecked = false;
        NavAyuda.IsChecked = false;
        BtnConfigGear.Background = GearActiveBrush;
        ViewModel.ActiveTab = "Admin";
    }

    private void NavButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton btn && btn.Tag is string tag)
        {
            ShowUserSection(tag);
        }
    }

    private async void BtnOpenSettings_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            if (!ViewModel.IsConnected)
            {
                await ViewModel.RefreshDataAsync(force: true);
            }

            if (!ViewModel.IsConnected)
            {
                MessageBox.Show(this,
                    ViewModel.DisconnectedBannerText,
                    "Sin conexión con el servicio",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync())
                {
                    return;
                }
            }

            ShowAdminSection();
        }, "Abrir configuración");

    private async void BtnLockAdmin_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            await ViewModel.LockTutorAsync();
            ShowUserSection("Inicio");
        }, "Bloquear administrador");

    private void AdminTab_Click(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton btn && btn.Tag is string tag)
        {
            AdminViewLista.Visibility = tag == "Lista" ? Visibility.Visible : Visibility.Collapsed;
            AdminViewRecientes.Visibility = tag == "Recientes" ? Visibility.Visible : Visibility.Collapsed;
            AdminViewRespaldo.Visibility = tag == "Respaldo" ? Visibility.Visible : Visibility.Collapsed;
            AdminViewSistema.Visibility = tag == "Sistema" ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private async void BtnRefresh_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            if (ViewModel.IsRefreshing) return;
            await ViewModel.RefreshDataAsync(force: true);
            if (ViewModel.IsConnected)
            {
                await ViewModel.ReloadConfigAsync();
            }
        }, "Recargar estado");

    private void BtnClearUserSearch_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.UserSearchQuery = string.Empty;
    }

    private void BtnClearExtensionSearch_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.ExtensionSearchQuery = string.Empty;
    }

    private void BtnClearPackSearch_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.SearchQuery = string.Empty;
    }

    private void BtnAppOpen_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string url) return;
        OpenWebUrl(url, allowHttp: false);
    }

    private void BtnServiceOpen_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string url) return;
        OpenWebUrl(url, allowHttp: false);
    }

    private void OpenWebUrl(string url, bool allowHttp)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return;
        bool schemeOk = uri.Scheme == Uri.UriSchemeHttps || (allowHttp && uri.Scheme == Uri.UriSchemeHttp);
        if (!schemeOk) return;
        if (ViewModel.IsHardBlocked(uri.Host) || Presets.IsKosherBlocked(uri.Host))
        {
            MessageBox.Show(this,
                $"«{uri.Host}» está bloqueado por una regla de bloqueo activa.",
                "Sitio bloqueado", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"No se pudo abrir el navegador: {ex.Message}\n\nDirección: {uri.AbsoluteUri}",
                "Abrir página", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ----------------- Autenticación de administrador -----------------

    private async Task<bool> EnsureAuthenticatedAsync()
    {
        if (ViewModel.HasValidLocalSession()) return true;

        if (!ViewModel.IsConnected)
        {
            MessageBox.Show(this,
                ViewModel.DisconnectedBannerText,
                "Sin conexión con el servicio",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return false;
        }

        if (!ViewModel.IsPasswordConfigured)
        {
            var initDlg = new PasswordDialog(
                requireConfirmation: true,
                headerText: "Configurar contraseña maestra inicial",
                subtitleText: "Esta contraseña protegerá la configuración de LockSuite. Guardala en un lugar seguro.",
                okButtonText: "Guardar")
            {
                Owner = this,
                Title = "Configurar Contraseña Maestra Inicial — LockSuite"
            };
            if (initDlg.ShowDialog() == true && !string.IsNullOrWhiteSpace(initDlg.Password))
            {
                var (initSuccess, initErr) = await ViewModel.SetInitialPasswordAsync(initDlg.Password);
                if (initSuccess)
                {
                    await ViewModel.AuthenticateTutorAsync(initDlg.Password);
                    MessageBox.Show(this, "Contraseña maestra configurada exitosamente.", "Éxito", MessageBoxButton.OK, MessageBoxImage.Information);
                    return true;
                }
                else
                {
                    MessageBox.Show(this, initErr ?? "No se pudo configurar la contraseña", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                    return false;
                }
            }
            return false;
        }

        var dlg = new PasswordDialog { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            var (success, error) = await ViewModel.AuthenticateTutorAsync(dlg.Password);
            if (success)
            {
                return true;
            }
            else
            {
                MessageBox.Show(this, error ?? "Contraseña incorrecta", "Autenticación Denegada", MessageBoxButton.OK, MessageBoxImage.Warning);
                return false;
            }
        }

        return false;
    }

    private async Task HandleMutationFailureAsync(bool sessionExpired, string? error, string fallbackMessage)
    {
        if (sessionExpired)
        {
            MessageBox.Show(this,
                error ?? "La sesión del administrador expiró. Volvé a autenticarte para aplicar cambios.",
                "Sesión Expirada", MessageBoxButton.OK, MessageBoxImage.Warning);
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync())
                {
                    ShowUserSection("Inicio");
                }
            }
            return;
        }

        MessageBox.Show(this, error ?? fallbackMessage, "Error", MessageBoxButton.OK, MessageBoxImage.Error);
    }

    // ----------------- Gestión de paquetes y dominios (Admin) -----------------

    private async void ChkPackToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox chk || chk.DataContext is not PackViewModel pack) return;
        bool desired = chk.IsChecked == true;

        await RunMutationAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync())
                {
                    pack.Enabled = !desired;
                    return;
                }

                if (pack.Blocks && !desired)
                {
                    var confirm = MessageBox.Show(this,
                        $"Vas a desactivar «{pack.Name}».\n\nMientras esté desactivado, esos sitios dejan de estar bloqueados si algún paquete los permite (por ejemplo, el buscador de Google o Gemini).\n\n¿Continuar?",
                        "Desactivar bloqueo", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                    if (confirm != MessageBoxResult.Yes)
                    {
                        pack.Enabled = true;
                        return;
                    }
                }

                var (ok, expired, err) = await ViewModel.TogglePackDetailedAsync(pack);
                if (!ok)
                {
                    pack.Enabled = !desired;
                    await HandleMutationFailureAsync(expired, err, "Error al actualizar el estado del paquete");
                }
            }
        }, "Cambiar paquete", onConcurrentReject: () => pack.Enabled = !desired);
    }

    private async void BtnServiceToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.DataContext is not PackViewModel pack) return;

        await RunMutationAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync()) return;

                bool previous = pack.Enabled;
                pack.Enabled = !previous;

                var (ok, expired, err) = await ViewModel.TogglePackDetailedAsync(pack);
                if (!ok)
                {
                    pack.Enabled = previous;
                    await HandleMutationFailureAsync(expired, err,
                        $"No se pudo actualizar «{pack.Title}». Verificá que el servicio LockSuite esté en ejecución.");
                    return;
                }

                if (pack.Enabled)
                {
                    MessageBox.Show(this,
                        $"{pack.Title} quedó permitido y ya aparece en la pantalla de inicio del usuario.\n\nSi el navegador ya tenía la página abierta, recargala (F5).",
                        "Servicio permitido", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    MessageBox.Show(this,
                        $"{pack.Title} quedó bloqueado.\n\nLo que ya estaba abierto puede seguir funcionando unos minutos hasta que venzan la caché DNS y la autorización temporal.",
                        "Servicio bloqueado", MessageBoxButton.OK, MessageBoxImage.Information);
                }
            }
        }, "Cambiar servicio");
    }

    private async void BtnAddDomain_Click(object sender, RoutedEventArgs e)
        => await RunMutationAsync(() => OpenAddOrBlockDomainDialogAsync(defaultBlock: false), "Permitir dominio");

    private async void BtnBlockDomain_Click(object sender, RoutedEventArgs e)
        => await RunMutationAsync(() => OpenAddOrBlockDomainDialogAsync(defaultBlock: true), "Bloquear dominio");

    private async Task OpenAddOrBlockDomainDialogAsync(bool defaultBlock)
    {
        using (ViewModel.PauseRefresh())
        {
            if (!await EnsureAuthenticatedAsync()) return;

            var existingPacks = ViewModel.CustomPackNames();
            var reservedPacks = ViewModel.ReservedPackNames();
            var dlg = new AddDomainDialog(existingPacks, defaultBlock: defaultBlock, reservedPackNames: reservedPacks)
            {
                Owner = this
            };

            if (dlg.ShowDialog() != true) return;

            bool isBlock = dlg.IsBlockDomain;
            if (!isBlock && Presets.CoversKosherBlockedSites(dlg.Domain))
            {
                var confirm = MessageBox.Show(this,
                    $"«{dlg.Domain}» abarca el buscador de Google y/o Gemini.\n\n" +
                    "Esas partes van a seguir bloqueadas por el «Bloqueo fijo» mientras esté activo, pero se habilitarían muchos otros servicios de Google (Play, Noticias, Mapas, etc.).\n\n" +
                    "Para Gmail, Chat, Drive y Fotos conviene usar sus tarjetas en Configuración. ¿Agregar igual?",
                    "Dominio muy amplio", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes) return;
            }

            string domain = dlg.Domain;
            string? selectedPack = dlg.SelectedPack;

            if (isBlock)
            {
                var (ok, expired, err) = await ViewModel.AddCustomBlockedDomainDetailedAsync(domain);
                if (ok)
                {
                    MessageBox.Show(this, $"El dominio '{domain}' fue agregado a «{DomainBackupText.CustomBlockedPackName}».", "Dominio Prohibido", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    await HandleMutationFailureAsync(expired, err, "No se pudo bloquear el dominio.");
                }
            }
            else
            {
                var (ok, expired, err) = await ViewModel.AddDomainDetailedAsync(domain, selectedPack);
                if (ok)
                {
                    MessageBox.Show(this, $"Dominio '{domain}' agregado a la lista blanca.", "Dominio Permitido", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    await HandleMutationFailureAsync(expired, err, "No se pudo agregar el dominio.");
                }
            }
        }
    }

    private async void BtnRemoveDomain_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string domain) return;

        await RunMutationAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync()) return;

                string normalizedTarget = DomainMatcher.Normalize(domain);
                bool inBlockPack = ViewModel.Packs.Any(p => p.Blocks &&
                    p.Domains.Any(d => string.Equals(DomainMatcher.Normalize(d), normalizedTarget, StringComparison.OrdinalIgnoreCase)));
                string question = inBlockPack
                    ? $"«{domain}» está en un paquete de bloqueo. Si lo quitás, deja de estar bloqueado cuando algún paquete lo permita.\n\n¿Quitarlo del bloqueo?"
                    : $"¿Seguro que desea eliminar '{domain}' de la lista blanca?\n\n(Se quita de todos los paquetes donde aparece. Se puede volver a agregar con «+ Permitir Dominio».)";
                var result = MessageBox.Show(this, question, "Confirmar Eliminación", MessageBoxButton.YesNo,
                    inBlockPack ? MessageBoxImage.Warning : MessageBoxImage.Question);
                if (result != MessageBoxResult.Yes) return;

                var (ok, expired, err) = await ViewModel.RemoveDomainDetailedAsync(domain);
                if (!ok)
                {
                    await HandleMutationFailureAsync(expired, err, "No se pudo eliminar el dominio.");
                }
            }
        }, "Eliminar dominio");
    }

    private async void BtnAllowBlocked_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string domain) return;

        await RunMutationAsync(async () =>
        {
            if (ViewModel.IsHardBlocked(domain))
            {
                MessageBox.Show(this,
                    $"«{domain}» está bloqueado a propósito por un paquete de bloqueo (por ejemplo, «Bloqueo fijo: buscador de Google y Gemini»).\n\n" +
                    "Agregarlo a la lista blanca no lo habilitaría.",
                    "Bloqueo fijo", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync()) return;

                var (ok, expired, err) = await ViewModel.AddDomainDetailedAsync(domain, Presets.CustomPackName);
                if (ok)
                {
                    MessageBox.Show(this, $"El dominio '{domain}' ha sido permitido y agregado a la lista blanca.", "Dominio Permitido", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    await HandleMutationFailureAsync(expired, err, "No se pudo autorizar el dominio.");
                }
            }
        }, "Permitir dominio bloqueado");
    }

    private async void BtnClearBlocked_Click(object sender, RoutedEventArgs e)
        => await RunMutationAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync()) return;

                var (ok, expired, err) = await ViewModel.ClearRecentBlockedDetailedAsync();
                if (ok)
                {
                    MessageBox.Show(this, "Historial de dominios bloqueados vaciado.", "Historial Limpio", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    await HandleMutationFailureAsync(expired, err, "No se pudo vaciar el historial.");
                }
            }
        }, "Vaciar historial bloqueados");

    // ----------------- Exportar e Importar copia de seguridad (.txt) -----------------

    private async void BtnExportBackup_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync()) return;

                var dlg = new Microsoft.Win32.SaveFileDialog
                {
                    Title = "Exportar copia de seguridad de dominios",
                    Filter = "Archivo de texto (*.txt)|*.txt|Todos los archivos (*.*)|*.*",
                    FileName = $"LockSuite-dominios-{DateTime.Now:yyyy-MM-dd}.txt",
                    DefaultExt = ".txt"
                };

                if (dlg.ShowDialog(this) != true) return;

                try
                {
                    string content = await ViewModel.ExportDomainsBackupAsync();
                    File.WriteAllText(dlg.FileName, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                    MessageBox.Show(this,
                        $"Copia de seguridad exportada correctamente en:\n{dlg.FileName}",
                        "Exportación completada", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, $"No se pudo guardar el archivo: {ex.Message}", "Error al exportar", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }, "Exportar respaldo");

    private async void BtnImportBackup_Click(object sender, RoutedEventArgs e)
        => await RunMutationAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync()) return;

                var dlg = new Microsoft.Win32.OpenFileDialog
                {
                    Title = "Importar archivo de dominios (.txt)",
                    Filter = "Archivo de texto (*.txt)|*.txt|Todos los archivos (*.*)|*.*"
                };

                if (dlg.ShowDialog(this) != true) return;

                string fileContent;
                try
                {
                    fileContent = File.ReadAllText(dlg.FileName);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, $"No se pudo leer el archivo: {ex.Message}", "Error al leer", MessageBoxButton.OK, MessageBoxImage.Error);
                    return;
                }

                var preview = DomainBackupText.Import(fileContent);
                if (!preview.Success)
                {
                    MessageBox.Show(this, preview.ErrorMessage ?? "El archivo no contiene dominios válidos.", "Archivo inválido", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                bool replaceCustom = false;
                if (preview.IsFullBackup)
                {
                    var confirm = MessageBox.Show(this,
                        $"Se detectó una copia de seguridad completa de LockSuite:\n\n" +
                        $"• Paquetes activos: {preview.EnabledPacksCount}\n" +
                        $"• Patrones permitidos activos: {preview.AppliedAllowPatternsCount}\n" +
                        $"• Patrones prohibidos activos: {preview.AppliedBlockPatternsCount}\n" +
                        (preview.InvalidPatterns.Count > 0 ? $"• Líneas inválidas ignoradas: {preview.InvalidPatterns.Count}\n" : "") +
                        "\n¿Aplicar esta configuración ahora?",
                        "Confirmar importación", MessageBoxButton.YesNo, MessageBoxImage.Question);
                    if (confirm != MessageBoxResult.Yes) return;
                }
                else
                {
                    var mode = MessageBox.Show(this,
                        "Se detectó una lista simple de dominios.\n\n" +
                        "• SÍ = Combinar con los dominios personalizados actuales.\n" +
                        "• NO = Reemplazar los dominios personalizados actuales con los del archivo.\n" +
                        "• Cancelar = No hacer cambios.",
                        "Modo de importación", MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
                    if (mode == MessageBoxResult.Cancel) return;
                    replaceCustom = (mode == MessageBoxResult.No);
                }

                var (ok, expired, result, err) = await ViewModel.ImportDomainsBackupAsync(fileContent, replaceCustom);
                if (ok && result != null)
                {
                    string extra = result.InvalidPatterns.Count > 0
                        ? $"\n\nPatrones inválidos omitidos ({result.InvalidPatterns.Count}): {string.Join(", ", result.InvalidPatterns.Take(5))}"
                        : "";
                    MessageBox.Show(this,
                        $"Dominios importados y aplicados correctamente.\n\n" +
                        $"• Paquetes permitidos activos: {result.EnabledPacksCount}\n" +
                        $"• Patrones permitidos: {result.AppliedAllowPatternsCount}\n" +
                        $"• Patrones prohibidos: {result.AppliedBlockPatternsCount}{extra}",
                        "Importación exitosa", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    await HandleMutationFailureAsync(expired, err, "No se pudo importar el archivo de dominios.");
                }
            }
        }, "Importar respaldo");

    // ----------------- Configuración del sistema, actualizaciones y contraseña -----------------

    private async void BtnCheckUpdate_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            var (ok, _, err) = await ViewModel.TriggerUpdateCheckAsync();
            if (!ok && !string.IsNullOrWhiteSpace(err))
            {
                MessageBox.Show(this, err, "Actualización de LockSuite", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }, "Comprobar actualizaciones");

    private async void BtnChangePassword_Click(object sender, RoutedEventArgs e)
        => await RunMutationAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync()) return;

                var dlgOld = new PasswordDialog(
                    requireConfirmation: false,
                    headerText: "Confirmar contraseña actual",
                    subtitleText: "Ingresá la contraseña maestra actual del administrador.",
                    okButtonText: "Continuar")
                {
                    Owner = this,
                    Title = "Confirmar Contraseña Actual — LockSuite"
                };
                if (dlgOld.ShowDialog() != true) return;

                var dlgNew = new PasswordDialog(
                    requireConfirmation: true,
                    headerText: "Nueva contraseña maestra",
                    subtitleText: "Ingresá y confirmá la nueva contraseña del administrador (mínimo 6 caracteres).",
                    okButtonText: "Guardar")
                {
                    Owner = this,
                    Title = "Nueva Contraseña Maestra — LockSuite"
                };
                if (dlgNew.ShowDialog() != true) return;

                var (success, expired, error) = await ViewModel.ChangePasswordDetailedAsync(dlgOld.Password, dlgNew.Password);
                if (success)
                {
                    MessageBox.Show(this, "Contraseña maestra actualizada exitosamente.", "Éxito", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    await HandleMutationFailureAsync(expired, error, "Error al cambiar contraseña");
                }
            }
        }, "Cambiar contraseña");

    private async void BtnTestWfp_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync()) return;

                var (ok, expired, output, err) = await ViewModel.RunWfpTestDetailedAsync();
                if (ok)
                {
                    MessageBox.Show(this, output ?? "Test iniciado", "Estado de Filtros WFP", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    await HandleMutationFailureAsync(expired, err, "No se pudo verificar el estado de WFP.");
                }
            }
        }, "Verificar WFP");

    private async Task HandlePolicyCheckBoxClickAsync(
        Func<bool> readCurrent,
        Action<bool> revertModel,
        Func<bool, Task<(bool Success, bool SessionExpired, string? Error)>> mutation,
        string errorFallback)
    {
        bool desired = readCurrent();

        await RunMutationAsync(async () =>
        {
            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync())
                {
                    revertModel(!desired);
                    return;
                }

                var (ok, expired, err) = await mutation(desired);
                if (!ok)
                {
                    revertModel(!desired);
                    await HandleMutationFailureAsync(expired, err, errorFallback);
                }
            }
        }, "Cambiar política de red", onConcurrentReject: () => revertModel(!desired));
    }

    private async void ChkLearningMode_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox)
        {
            await HandlePolicyCheckBoxClickAsync(
                () => ViewModel.LearningMode,
                v => ViewModel.LearningMode = v,
                ViewModel.SetLearningModeDetailedAsync,
                "No se pudo cambiar el modo aprendizaje.");
        }
    }

    private async void ChkAllowLocalNetwork_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox)
        {
            await HandlePolicyCheckBoxClickAsync(
                () => ViewModel.AllowLocalNetwork,
                v => ViewModel.AllowLocalNetwork = v,
                ViewModel.SetAllowLocalNetworkDetailedAsync,
                "No se pudo cambiar el permiso de red local.");
        }
    }

    private async void ChkSniInspection_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox)
        {
            await HandlePolicyCheckBoxClickAsync(
                () => ViewModel.SniInspectionEnabled,
                v => ViewModel.SniInspectionEnabled = v,
                ViewModel.SetSniInspectionDetailedAsync,
                "No se pudo cambiar la inspección SNI.");
        }
    }

    // ----------------- Wi-Fi pública / portal cautivo (Usuario, sin contraseña) -----------------

    private async void BtnUserCaptivePortalStart_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            var (ok, portalUrl, outcome, err) = await ViewModel.StartCaptivePortalForUserAsync(5);
            if (ok)
            {
                if (string.Equals(outcome, "CleanInternet", StringComparison.OrdinalIgnoreCase))
                {
                    MessageBox.Show(this,
                        "Ya tenés conexión directa a internet (no se detectó ningún portal cautivo de Wi-Fi).\n\nPodés cerrar la ventana de portal cautivo si no la necesitás.",
                        "Internet disponible", MessageBoxButton.OK, MessageBoxImage.Information);
                    return;
                }

                string urlToOpen = !string.IsNullOrWhiteSpace(portalUrl) ? portalUrl! : DefaultCaptivePortalUrl;
                OpenWebUrl(urlToOpen, allowHttp: true);
            }
            else
            {
                MessageBox.Show(this, err ?? "No se pudo abrir el modo portal cautivo.", "Portal Cautivo", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }, "Iniciar portal cautivo");

    private void BtnUserCaptivePortalOpen_Click(object sender, RoutedEventArgs e)
    {
        if (string.Equals(ViewModel.CaptivePortalOutcome, "CleanInternet", StringComparison.OrdinalIgnoreCase) &&
            string.IsNullOrWhiteSpace(ViewModel.CaptivePortalUrl))
        {
            MessageBox.Show(this,
                "Ya tenés conexión directa a internet (no se detectó ningún portal cautivo de Wi-Fi).",
                "Internet disponible", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string urlToOpen = !string.IsNullOrWhiteSpace(ViewModel.CaptivePortalUrl)
            ? ViewModel.CaptivePortalUrl!
            : DefaultCaptivePortalUrl;
        OpenWebUrl(urlToOpen, allowHttp: true);
    }

    private async void BtnCaptivePortalEnd_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            var (ok, err) = await ViewModel.EndCaptivePortalForUserAsync();
            if (!ok)
            {
                MessageBox.Show(this, err ?? "No se pudo cerrar el modo portal cautivo.", "Error", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }, "Finalizar portal cautivo");

    // ----------------- Extensiones aprobadas del navegador -----------------

    private async void BtnToggleExtension_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not ExtensionItemViewModel item) return;

        await RunSafeAsync(async () =>
        {
            var (ok, _, err) = await ViewModel.ToggleBrowserExtensionAsync(item);
            if (!ok && !string.IsNullOrWhiteSpace(err))
            {
                MessageBox.Show(this, err, "Extensiones", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }, "Cambiar extensión");
    }

    private void BtnCopyExtensionDetailsUrl_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement el || el.Tag is not ExtensionItemViewModel item) return;
        if (string.IsNullOrWhiteSpace(item.ChromeDetailsUrl)) return;

        try
        {
            Clipboard.SetText(item.ChromeDetailsUrl);
            item.LastFeedbackIsWarning = false;
            item.LastFeedback = $"Ruta copiada: {item.ChromeDetailsUrl} — Pegala en la barra de direcciones de Chrome/Brave (o abrí edge://extensions en Edge) y activá «Permitir secuencias de comandos de usuario».";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this,
                $"No se pudo copiar al portapapeles ({ex.Message}).\n\nAbrí manualmente:\n{item.ChromeDetailsUrl}",
                "Copiar ruta", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private async void BtnRestartBrowsers_Click(object sender, RoutedEventArgs e)
        => await RunSafeAsync(async () =>
        {
            var running = BrowserProcessHelper.GetRunningBrowsers();
            if (running.Count == 0)
            {
                ViewModel.RefreshRunningBrowsersState();
                MessageBox.Show(this,
                    "No hay navegadores abiertos ni en segundo plano en este momento. Al abrir tu navegador, las extensiones se aplicarán automáticamente.",
                    "Extensiones", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            string names = string.Join(", ", running.Select(b => b.DisplayName));
            var confirm = MessageBox.Show(this,
                $"Se encontraron procesos activos (incluidos procesos en segundo plano) de:\n• {names}\n\n" +
                "Reiniciarlos cerrará sus pestañas abiertas para recargar al instante las extensiones agregadas o quitadas.\n\n" +
                "¿Querés reiniciar los navegadores ahora?",
                "Reiniciar navegadores",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes) return;

            var res = await Task.Run(() => BrowserProcessHelper.RestartBrowsers(running));
            ViewModel.RefreshRunningBrowsersState();

            string msg = res.RelaunchedNames.Count > 0
                ? $"Se reiniciaron los navegadores ({string.Join(", ", res.RelaunchedNames)}). Las extensiones ya deberían aplicarse en pocos segundos."
                : "Se cerraron los procesos ocultos en segundo plano. Cuando abras el navegador, las extensiones ya aparecerán listas.";
            MessageBox.Show(this, msg, "Extensiones aplicadas", MessageBoxButton.OK, MessageBoxImage.Information);
        }, "Reiniciar navegadores");

    private void BtnOpenBrowserPolicy_Click(object sender, RoutedEventArgs e)
    {
        if (BrowserProcessHelper.TryOpenPolicyPage(out var browserName))
        {
            MessageBox.Show(this,
                $"Se abrió la pantalla de políticas en {browserName}. Tocá el botón «Volver a cargar las políticas» arriba a la izquierda para aplicar los cambios sin cerrar tus pestañas.",
                "Recargar políticas", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            Clipboard.SetText("chrome://policy");
            MessageBox.Show(this,
                "No se pudo abrir automáticamente en el navegador activo. Copiamos «chrome://policy» al portapapeles: pegalo en la barra de direcciones y tocá «Volver a cargar las políticas».",
                "Recargar políticas", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this,
                $"Abrí «chrome://policy» en tu navegador y tocá «Volver a cargar las políticas». ({ex.Message})",
                "Recargar políticas", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    // ----------------- Modo de prueba (trial) -----------------

    private void OnTrialAwaiting()
    {
        _trayIcon?.ShowNotification(
            "Período de prueba terminado",
            "Elegí si conservar LockSuite de forma permanente o quitarlo.",
            isWarning: true);

        _ = Dispatcher.InvokeAsync(() => RunSafeAsync(ShowTrialDialogAsync, "Mostrar diálogo de prueba"));
    }

    private async Task ShowTrialDialogAsync()
    {
        if (_trialHandling) return;
        _trialHandling = true;
        try
        {
            using (ViewModel.PauseRefresh())
            {
                EnsureWindowVisibleForDialog();
                var dlg = new TrialEndedDialog(ViewModel.TrialRequireTutorToRemove) { Owner = this };
                bool? r = dlg.ShowDialog();
                if (r == true)
                {
                    await DoTrialKeepAsync();
                }
                else if (dlg.RemoveRequested)
                {
                    await DoTrialRemoveAsync();
                }
            }
        }
        finally
        {
            _trialHandling = false;
        }
    }

    private async void BtnTrialKeep_Click(object sender, RoutedEventArgs e)
        => await RunMutationAsync(DoTrialKeepAsync, "Conservar LockSuite");

    private async void BtnTrialRemove_Click(object sender, RoutedEventArgs e)
        => await RunMutationAsync(DoTrialRemoveAsync, "Quitar LockSuite");

    private async Task DoTrialKeepAsync()
    {
        var (ok, _, err) = await ViewModel.DecideTrialDetailedAsync(true, null);
        if (ok)
        {
            MessageBox.Show(this, "LockSuite quedará instalado de forma permanente en este equipo. A partir de ahora, solo el administrador podrá quitarlo.", "LockSuite conservado", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        else
        {
            MessageBox.Show(this, err ?? "No se pudo registrar la decisión.", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async Task DoTrialRemoveAsync()
    {
        using (ViewModel.PauseRefresh())
        {
            var confirm = MessageBox.Show(this,
                "Se desinstalará LockSuite por completo y se restaurará el acceso a internet sin filtro. ¿Continuar?",
                "Quitar LockSuite", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.Yes) return;

            string? token = null;
            if (ViewModel.TrialRequireTutorToRemove)
            {
                if (!ViewModel.IsConnected)
                {
                    MessageBox.Show(this, ViewModel.DisconnectedBannerText, "Sin conexión con el servicio", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                // Pedir siempre la contraseña del tutor explícitamente sin reutilizar sesión previa.
                var authDlg = new PasswordDialog(
                    requireConfirmation: false,
                    headerText: "Autorización del tutor",
                    subtitleText: "Para quitar LockSuite de forma permanente, ingresá la contraseña maestra del administrador.",
                    okButtonText: "Confirmar")
                {
                    Owner = this,
                    Title = "Autorización Requerida — LockSuite"
                };
                if (authDlg.ShowDialog() != true) return;

                var (authOk, authErr) = await ViewModel.AuthenticateTutorAsync(authDlg.Password);
                if (!authOk)
                {
                    MessageBox.Show(this, authErr ?? "Contraseña incorrecta.", "Autenticación Denegada", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
                token = ViewModel.SessionToken;
            }

            var (ok, expired, err) = await ViewModel.DecideTrialDetailedAsync(false, token);
            if (ok)
            {
                MessageBox.Show(this, "LockSuite se está quitando de este equipo. La aplicación se cerrará.", "Quitando LockSuite", MessageBoxButton.OK, MessageBoxImage.Information);
                _explicitExit = true;
                Application.Current.Shutdown();
            }
            else
            {
                await HandleMutationFailureAsync(expired, err, "No se pudo quitar LockSuite.");
            }
        }
    }
}
