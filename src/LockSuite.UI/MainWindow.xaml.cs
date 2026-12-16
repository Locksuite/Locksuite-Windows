using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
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
    private bool _trialHandling;
    private bool _wasDnsDown;

    public MainWindow()
    {
        InitializeComponent();
        Loaded += OnWindowLoaded;
    }

    private void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        if (_trayIcon == null)
        {
            _trayIcon = new TrayIconHelper(RestoreFromTray, ExitFromTray, OpenFeedbackFromTray);
            _trayIcon.UpdateStatusTooltip($"LockSuite — {ViewModel.StatusMessage}");
        }

        _wasDnsDown = ViewModel.IsDnsDown;
        ViewModel.TrialAwaitingDecision += OnTrialAwaiting;
        ViewModel.PropertyChanged += OnViewModelPropertyChanged;
        ShowUserSection("Inicio");
    }

    protected override void OnClosed(EventArgs e)
    {
        ViewModel.TrialAwaitingDecision -= OnTrialAwaiting;
        ViewModel.PropertyChanged -= OnViewModelPropertyChanged;
        _trayIcon?.Dispose();
        _trayIcon = null;
        base.OnClosed(e);
    }

    private void RestoreFromTray()
    {
        Dispatcher.Invoke(() =>
        {
            if (!IsVisible) Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
            Topmost = true;
            Topmost = false;
            Focus();
        });
    }

    private void ExitFromTray()
    {
        Dispatcher.Invoke(() => Application.Current.Shutdown());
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
            bool isDnsDown = ViewModel.IsDnsDown;
            if (isDnsDown && !_wasDnsDown)
            {
                _trayIcon?.ShowNotification(
                    "Resolutor DNS detenido",
                    "El puerto 53 está ocupado por otro programa. La red sigue bloqueada hasta resolverlo.",
                    isWarning: true);
            }
            _wasDnsDown = isDnsDown;
        }
        else if (e.PropertyName == nameof(MainViewModel.StatusMessage))
        {
            _trayIcon?.UpdateStatusTooltip($"LockSuite — {ViewModel.StatusMessage}");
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
        ViewAyuda.Visibility = tag == "Ayuda" ? Visibility.Visible : Visibility.Collapsed;
        ViewAdmin.Visibility = Visibility.Collapsed;

        NavInicio.IsChecked = tag == "Inicio";
        NavPortalCautivo.IsChecked = tag == "PortalCautivo";
        NavAyuda.IsChecked = tag == "Ayuda";
        BtnConfigGear.Background = Brushes.Transparent;
        ViewModel.ActiveTab = tag;
    }

    private void ShowAdminSection()
    {
        ViewInicio.Visibility = Visibility.Collapsed;
        ViewPortalCautivo.Visibility = Visibility.Collapsed;
        ViewAyuda.Visibility = Visibility.Collapsed;
        ViewAdmin.Visibility = Visibility.Visible;

        NavInicio.IsChecked = false;
        NavPortalCautivo.IsChecked = false;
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
    {
        if (!ViewModel.IsConnected)
        {
            await ViewModel.RefreshDataAsync();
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
    }

    private async void BtnLockAdmin_Click(object sender, RoutedEventArgs e)
    {
        await ViewModel.LockTutorAsync();
        ShowUserSection("Inicio");
    }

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
    {
        await ViewModel.RefreshDataAsync();
        await ViewModel.ReloadConfigAsync();
    }

    private void BtnClearUserSearch_Click(object sender, RoutedEventArgs e)
    {
        ViewModel.UserSearchQuery = string.Empty;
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
        if (ViewModel.IsHardBlocked(uri.Host) || Presets.IsKosherBlocked(uri.Host)) return;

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
        if (ViewModel.IsAuthenticated) return true;

        if (!ViewModel.IsPasswordConfigured)
        {
            var initDlg = new PasswordDialog
            {
                Owner = this,
                Title = "Configurar Contraseña Maestra Inicial"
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
        if (sender is CheckBox chk && chk.DataContext is PackViewModel pack)
        {
            bool desired = chk.IsChecked == true;

            using (ViewModel.PauseRefresh())
            {
                if (!await EnsureAuthenticatedAsync())
                {
                    chk.IsChecked = !desired;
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
                        chk.IsChecked = true;
                        pack.Enabled = true;
                        return;
                    }
                }
            }

            var (ok, expired, err) = await ViewModel.TogglePackDetailedAsync(pack);
            if (!ok)
            {
                chk.IsChecked = !desired;
                pack.Enabled = !desired;
                await HandleMutationFailureAsync(expired, err, "Error al actualizar el estado del paquete");
            }
        }
    }

    private async void BtnServiceToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.DataContext is not PackViewModel pack) return;

        using (ViewModel.PauseRefresh())
        {
            if (!await EnsureAuthenticatedAsync()) return;
        }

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

    private async void BtnAddDomain_Click(object sender, RoutedEventArgs e)
        => await OpenAddOrBlockDomainDialogAsync(defaultBlock: false);

    private async void BtnBlockDomain_Click(object sender, RoutedEventArgs e)
        => await OpenAddOrBlockDomainDialogAsync(defaultBlock: true);

    private async Task OpenAddOrBlockDomainDialogAsync(bool defaultBlock)
    {
        string domain;
        string? selectedPack;
        bool isBlock;

        using (ViewModel.PauseRefresh())
        {
            if (!await EnsureAuthenticatedAsync()) return;

            var existingPacks = ViewModel.CustomPackNames();
            var dlg = new AddDomainDialog(existingPacks, defaultBlock: defaultBlock) { Owner = this };

            if (dlg.ShowDialog() != true) return;

            isBlock = dlg.IsBlockDomain;
            if (!isBlock && Presets.CoversKosherBlockedSites(dlg.Domain))
            {
                var confirm = MessageBox.Show(this,
                    $"«{dlg.Domain}» abarca el buscador de Google y/o Gemini.\n\n" +
                    "Esas partes van a seguir bloqueadas por el «Bloqueo fijo» mientras esté activo, pero se habilitarían muchos otros servicios de Google (Play, Noticias, Mapas, etc.).\n\n" +
                    "Para Gmail, Chat, Drive y Fotos conviene usar sus tarjetas en Configuración. ¿Agregar igual?",
                    "Dominio muy amplio", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes) return;
            }

            domain = dlg.Domain;
            selectedPack = dlg.SelectedPack;
        }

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

    private async void BtnRemoveDomain_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string domain)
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
            }

            var (ok, expired, err) = await ViewModel.RemoveDomainDetailedAsync(domain);
            if (!ok)
            {
                await HandleMutationFailureAsync(expired, err, "No se pudo eliminar el dominio.");
            }
        }
    }

    private async void BtnAllowBlocked_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string domain)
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
            }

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
    }

    private async void BtnClearBlocked_Click(object sender, RoutedEventArgs e)
    {
        using (ViewModel.PauseRefresh())
        {
            if (!await EnsureAuthenticatedAsync()) return;
        }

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

    // ----------------- Exportar e Importar copia de seguridad (.txt) -----------------

    private async void BtnExportBackup_Click(object sender, RoutedEventArgs e)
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
    }

    private async void BtnImportBackup_Click(object sender, RoutedEventArgs e)
    {
        string fileContent;
        bool replaceCustom = false;

        using (ViewModel.PauseRefresh())
        {
            if (!await EnsureAuthenticatedAsync()) return;

            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Importar archivo de dominios (.txt)",
                Filter = "Archivo de texto (*.txt)|*.txt|Todos los archivos (*.*)|*.*"
            };

            if (dlg.ShowDialog(this) != true) return;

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

    // ----------------- Configuración del sistema y contraseña -----------------

    private async void BtnChangePassword_Click(object sender, RoutedEventArgs e)
    {
        string oldPassword;
        string newPassword;

        using (ViewModel.PauseRefresh())
        {
            if (!await EnsureAuthenticatedAsync()) return;

            var dlgOld = new PasswordDialog
            {
                Owner = this,
                Title = "Confirmar Contraseña Actual"
            };
            if (dlgOld.ShowDialog() != true) return;

            var dlgNew = new PasswordDialog
            {
                Owner = this,
                Title = "Nueva Contraseña Maestra"
            };
            if (dlgNew.ShowDialog() != true) return;

            if (dlgNew.Password.Length < 6)
            {
                MessageBox.Show(this, "La nueva contraseña debe tener al menos 6 caracteres.", "Contraseña Inválida", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var dlgConfirm = new PasswordDialog
            {
                Owner = this,
                Title = "Confirmar Nueva Contraseña Maestra"
            };
            if (dlgConfirm.ShowDialog() != true) return;

            if (!string.Equals(dlgNew.Password, dlgConfirm.Password, StringComparison.Ordinal))
            {
                MessageBox.Show(this, "Las contraseñas nuevas no coinciden.", "Error de Confirmación", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            oldPassword = dlgOld.Password;
            newPassword = dlgNew.Password;
        }

        var (success, error) = await ViewModel.ChangePasswordAsync(oldPassword, newPassword);
        if (success)
        {
            MessageBox.Show(this, "Contraseña maestra actualizada exitosamente.", "Éxito", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        else
        {
            MessageBox.Show(this, error ?? "Error al cambiar contraseña", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void BtnTestWfp_Click(object sender, RoutedEventArgs e)
    {
        using (ViewModel.PauseRefresh())
        {
            if (!await EnsureAuthenticatedAsync()) return;
        }

        string result = await ViewModel.RunWfpTestAsync();
        MessageBox.Show(this, result, "Estado de Filtros WFP", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async Task HandlePolicyCheckBoxClickAsync(
        CheckBox chk,
        Func<bool, Task<(bool Success, bool SessionExpired, string? Error)>> mutation,
        string errorFallback)
    {
        bool desired = chk.IsChecked == true;

        using (ViewModel.PauseRefresh())
        {
            if (!await EnsureAuthenticatedAsync())
            {
                chk.IsChecked = !desired;
                return;
            }
        }

        var (ok, expired, err) = await mutation(desired);
        if (!ok)
        {
            chk.IsChecked = !desired;
            await HandleMutationFailureAsync(expired, err, errorFallback);
        }
    }

    private async void ChkLearningMode_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox chk)
        {
            await HandlePolicyCheckBoxClickAsync(
                chk,
                ViewModel.SetLearningModeDetailedAsync,
                "No se pudo cambiar el modo aprendizaje.");
        }
    }

    private async void ChkAllowLocalNetwork_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox chk)
        {
            await HandlePolicyCheckBoxClickAsync(
                chk,
                ViewModel.SetAllowLocalNetworkDetailedAsync,
                "No se pudo cambiar el permiso de red local.");
        }
    }

    private async void ChkSniInspection_Click(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox chk)
        {
            await HandlePolicyCheckBoxClickAsync(
                chk,
                ViewModel.SetSniInspectionDetailedAsync,
                "No se pudo cambiar la inspección SNI.");
        }
    }

    // ----------------- Wi-Fi pública / portal cautivo (Usuario, sin contraseña) -----------------

    private async void BtnUserCaptivePortalStart_Click(object sender, RoutedEventArgs e)
    {
        var (ok, portalUrl, err) = await ViewModel.StartCaptivePortalForUserAsync(5);
        if (ok)
        {
            string urlToOpen = !string.IsNullOrWhiteSpace(portalUrl) ? portalUrl! : DefaultCaptivePortalUrl;
            OpenWebUrl(urlToOpen, allowHttp: true);
        }
        else
        {
            MessageBox.Show(this, err ?? "No se pudo abrir el modo portal cautivo.", "Portal Cautivo", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnUserCaptivePortalOpen_Click(object sender, RoutedEventArgs e)
    {
        string urlToOpen = !string.IsNullOrWhiteSpace(ViewModel.CaptivePortalUrl)
            ? ViewModel.CaptivePortalUrl!
            : DefaultCaptivePortalUrl;
        OpenWebUrl(urlToOpen, allowHttp: true);
    }

    private async void BtnCaptivePortalEnd_Click(object sender, RoutedEventArgs e)
    {
        var (ok, err) = await ViewModel.EndCaptivePortalForUserAsync();
        if (!ok)
        {
            MessageBox.Show(this, err ?? "No se pudo cerrar el modo portal cautivo.", "Error", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    // ----------------- Modo de prueba (trial) -----------------

    private void OnTrialAwaiting()
    {
        _trayIcon?.ShowNotification(
            "Período de prueba terminado",
            "Elegí si conservar LockSuite de forma permanente o quitarlo.",
            isWarning: true);

        _ = Dispatcher.InvokeAsync(ShowTrialDialogAsync);
    }

    private async Task ShowTrialDialogAsync()
    {
        if (_trialHandling) return;
        _trialHandling = true;
        try
        {
            using (ViewModel.PauseRefresh())
            {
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

    private async void BtnTrialKeep_Click(object sender, RoutedEventArgs e) => await DoTrialKeepAsync();

    private async void BtnTrialRemove_Click(object sender, RoutedEventArgs e) => await DoTrialRemoveAsync();

    private async Task DoTrialKeepAsync()
    {
        var (ok, err) = await ViewModel.DecideTrialAsync(true, null);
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
                if (!await EnsureAuthenticatedAsync()) return;
                token = ViewModel.SessionToken;
            }

            var (ok, err) = await ViewModel.DecideTrialAsync(false, token);
            if (ok)
            {
                MessageBox.Show(this, "LockSuite se está quitando de este equipo. La aplicación se cerrará.", "Quitando LockSuite", MessageBoxButton.OK, MessageBoxImage.Information);
                Application.Current.Shutdown();
            }
            else
            {
                MessageBox.Show(this, err ?? "No se pudo quitar LockSuite.", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }
}
