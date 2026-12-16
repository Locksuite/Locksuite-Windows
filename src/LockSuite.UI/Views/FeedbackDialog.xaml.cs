using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using LockSuite.Core;
using LockSuite.UI.Helpers;
using LockSuite.UI.ViewModels;
using Microsoft.Win32;

namespace LockSuite.UI.Views;

public partial class FeedbackDialog : Window
{
    private readonly MainViewModel _viewModel;
    private EncodedFeedbackImage? _screenshot;
    private bool _isSending;
    private bool _isCapturing;

    public FeedbackDialog(MainViewModel viewModel, EncodedFeedbackImage? initialScreenshot = null)
    {
        InitializeComponent();
        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));

        if (initialScreenshot != null)
        {
            SetScreenshot(initialScreenshot);
        }

        if (!_viewModel.IsConnected)
        {
            ShowFallbackBanner(
                "El servicio LockSuite no responde ahora. Igual podés intentar enviar el reporte o guardarlo como .zip en el Escritorio para enviarlo desde otro dispositivo.");
        }

        Loaded += (_, _) => TxtMessage.Focus();
    }

    private void SetScreenshot(EncodedFeedbackImage? img)
    {
        _screenshot = img;
        if (img == null)
        {
            ImgPreview.Source = null;
            BorderPreview.Visibility = Visibility.Collapsed;
            BtnClearImage.Visibility = Visibility.Collapsed;
            TxtScreenshotStatus.Text = "Sin captura adjunta";
            return;
        }

        ImgPreview.Source = img.Preview;
        BorderPreview.Visibility = Visibility.Visible;
        BtnClearImage.Visibility = Visibility.Visible;
        double kb = Math.Round(img.Bytes.Length / 1024.0, 0);
        TxtScreenshotStatus.Text = $"Adjunta ({img.Width}×{img.Height}, {kb:0} KB)";
    }

    private void ShowFallbackBanner(string text)
    {
        TxtFeedbackBanner.Text = text;
        BannerFallback.Visibility = Visibility.Visible;
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.V && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            if (Clipboard.ContainsImage())
            {
                TryAttachFromClipboard(showMissingWarning: false);
                e.Handled = true;
            }
        }
    }

    private async void BtnCaptureDelayed_Click(object sender, RoutedEventArgs e)
    {
        if (_isSending || _isCapturing) return;
        _isCapturing = true;
        Window? owner = Owner;
        WindowState prevOwnerState = owner?.WindowState ?? WindowState.Normal;
        bool restoreOwner = owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized;

        try
        {
            BtnCaptureDelayed.IsEnabled = false;
            for (int sec = 3; sec >= 1; sec--)
            {
                BtnCaptureDelayed.Content = $"Mostrá la pantalla ({sec} s)...";
                await Task.Delay(1000);
            }

            // Ocultar temporalmente LockSuite para capturar la ventana/error que está detrás.
            Hide();
            if (restoreOwner)
            {
                owner!.WindowState = WindowState.Minimized;
            }
            await Task.Delay(250);

            var captured = FeedbackHelper.CaptureScreenForWindow(owner ?? this);
            SetScreenshot(captured);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"No se pudo capturar la pantalla: {ex.Message}", "Captura de pantalla",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            if (restoreOwner && owner != null)
            {
                owner.WindowState = prevOwnerState;
            }
            if (!IsVisible)
            {
                Show();
            }
            Activate();
            BtnCaptureDelayed.Content = "📷 Capturar otra ventana (3 s)";
            BtnCaptureDelayed.IsEnabled = !_isSending;
            _isCapturing = false;
        }
    }

    private void BtnPasteImage_Click(object sender, RoutedEventArgs e)
    {
        TryAttachFromClipboard(showMissingWarning: true);
    }

    private void TryAttachFromClipboard(bool showMissingWarning)
    {
        try
        {
            var img = FeedbackHelper.TryFromClipboard();
            if (img == null)
            {
                if (showMissingWarning)
                {
                    MessageBox.Show(this,
                        "No hay una imagen en el portapapeles.\n\nPodés sacar una captura con Win + Shift + S (o Impr Pant) y después tocar «Pegar (Ctrl+V)».",
                        "Portapapeles sin imagen", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                return;
            }
            SetScreenshot(img);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"No se pudo leer la imagen del portapapeles: {ex.Message}", "Error de imagen",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnPickImage_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Seleccionar captura de pantalla",
            Filter = "Imágenes (*.png;*.jpg;*.jpeg;*.bmp)|*.png;*.jpg;*.jpeg;*.bmp|Todos los archivos (*.*)|*.*"
        };

        if (dlg.ShowDialog(this) != true) return;

        try
        {
            var img = FeedbackHelper.FromImageFile(dlg.FileName);
            SetScreenshot(img);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"No se pudo cargar la imagen: {ex.Message}", "Error de imagen",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void BtnClearImage_Click(object sender, RoutedEventArgs e)
    {
        SetScreenshot(null);
    }

    private FeedbackRequestDto BuildRequestDto()
    {
        bool includeDiag = ChkIncludeDiagnostics.IsChecked == true;
        return new FeedbackRequestDto
        {
            Message = TxtMessage.Text.Trim(),
            Contact = TxtContact.Text.Trim(),
            AppVersion = _viewModel.GetClientAppVersion(),
            OsVersion = Environment.OSVersion.VersionString,
            ScreenshotBase64 = _screenshot?.Base64,
            ClientDiagnostics = includeDiag ? _viewModel.BuildClientDiagnosticsSummary() : null,
            IncludeServiceDiagnostics = includeDiag
        };
    }

    private async void BtnSend_Click(object sender, RoutedEventArgs e)
    {
        if (_isSending || _isCapturing) return;

        string message = TxtMessage.Text.Trim();
        if (string.IsNullOrWhiteSpace(message))
        {
            MessageBox.Show(this, "Por favor escribí una breve descripción de lo que ocurrió.",
                "Falta descripción", MessageBoxButton.OK, MessageBoxImage.Warning);
            TxtMessage.Focus();
            return;
        }

        SetSendingState(true);
        try
        {
            var req = BuildRequestDto();
            var (ok, result, err) = await _viewModel.SendFeedbackAsync(req);
            if (ok)
            {
                string refLine = !string.IsNullOrWhiteSpace(result?.Id)
                    ? $"\n\nReferencia: {result.Id}"
                    : string.Empty;
                MessageBox.Show(this,
                    $"¡Gracias! Tu reporte se envió correctamente.{refLine}",
                    "Reporte enviado", MessageBoxButton.OK, MessageBoxImage.Information);
                DialogResult = true;
                Close();
                return;
            }

            ShowFallbackBanner(
                $"{err ?? "No se pudo enviar el reporte en este momento."}\n\nPodés reintentar o guardarlo como .zip en el Escritorio para enviarlo por otro medio.");
        }
        finally
        {
            SetSendingState(false);
        }
    }

    private void BtnSaveZip_Click(object sender, RoutedEventArgs e)
    {
        string message = TxtMessage.Text.Trim();
        if (string.IsNullOrWhiteSpace(message) && _screenshot == null)
        {
            MessageBox.Show(this, "Escribí al menos una descripción o adjuntá una captura antes de guardar el reporte.",
                "Reporte vacío", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        try
        {
            var req = BuildRequestDto();
            if (string.IsNullOrWhiteSpace(req.Message))
            {
                req.Message = "(Sin descripción de texto; ver captura y diagnóstico adjuntos)";
            }
            string path = FeedbackHelper.SaveOfflineZipReport(req, _screenshot, outputDirectory: null);
            MessageBox.Show(this,
                $"Reporte guardado en:\n{path}\n\nPodés enviarlo por correo o WhatsApp desde otro dispositivo.",
                "Reporte guardado (.zip)", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"No se pudo guardar el archivo .zip: {ex.Message}", "Error al guardar",
                MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void SetSendingState(bool sending)
    {
        _isSending = sending;
        BtnSend.IsEnabled = !sending;
        BtnSend.Content = sending ? "Enviando..." : "Enviar reporte";
        BtnCaptureDelayed.IsEnabled = !sending;
        BtnPasteImage.IsEnabled = !sending;
        BtnPickImage.IsEnabled = !sending;
        BtnClearImage.IsEnabled = !sending;
        BtnSaveZipFooter.IsEnabled = !sending;
        BtnSaveZipInline.IsEnabled = !sending;
    }
}
