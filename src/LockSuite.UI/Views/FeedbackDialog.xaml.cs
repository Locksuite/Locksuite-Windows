using System;
using System.ComponentModel;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using LockSuite.Core;
using LockSuite.UI.Helpers;
using LockSuite.UI.ViewModels;
using Microsoft.Win32;

namespace LockSuite.UI.Views;

public partial class FeedbackDialog : Window
{
    private const int SwHide = 0;
    private const int SwShow = 5;

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    private readonly MainViewModel _viewModel;
    private EncodedFeedbackImage? _screenshot;
    private bool _isSending;
    private bool _isCapturing;
    private bool _isClosed;
    private CancellationTokenSource? _captureCts;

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

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_isSending)
        {
            e.Cancel = true;
            return;
        }

        _isClosed = true;
        try { _captureCts?.Cancel(); } catch { }
        base.OnClosing(e);
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (_isSending || _isCapturing) return;
        if (e.Key == Key.V && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            try
            {
                if (Clipboard.ContainsImage())
                {
                    TryAttachFromClipboard(showMissingWarning: false);
                    e.Handled = true;
                }
            }
            catch (ExternalException)
            {
                // Portapapeles temporalmente bloqueado por otra aplicación.
            }
        }
    }

    private async void BtnCaptureDelayed_Click(object sender, RoutedEventArgs e)
    {
        if (_isSending || _isCapturing || _isClosed) return;
        _isCapturing = true;
        _captureCts = new CancellationTokenSource();
        CancellationToken ct = _captureCts.Token;

        Window? owner = Owner;
        IntPtr dlgHwnd = new WindowInteropHelper(this).Handle;
        IntPtr ownerHwnd = owner != null ? new WindowInteropHelper(owner).Handle : IntPtr.Zero;
        bool hideOwner = owner != null && owner.IsVisible && owner.WindowState != WindowState.Minimized && ownerHwnd != IntPtr.Zero;
        bool hidden = false;
        Exception? captureError = null;

        // Resolver las coordenadas del monitor ANTES de ocultar las ventanas.
        Rectangle targetBounds = FeedbackHelper.ResolveTargetMonitorBounds(owner ?? this);

        try
        {
            BtnCaptureDelayed.IsEnabled = false;
            for (int sec = 3; sec >= 1; sec--)
            {
                if (_isClosed || ct.IsCancellationRequested) return;
                BtnCaptureDelayed.Content = $"Mostrá la pantalla ({sec} s)...";
                await Task.Delay(1000, ct);
            }

            if (_isClosed || ct.IsCancellationRequested) return;

            // Ocultar temporalmente por Win32 ShowWindow (sin llamar Window.Hide() sobre un diálogo modal).
            if (dlgHwnd != IntPtr.Zero)
            {
                ShowWindow(dlgHwnd, SwHide);
            }
            if (hideOwner)
            {
                ShowWindow(ownerHwnd, SwHide);
            }
            hidden = true;

            await Task.Delay(250, ct);
            if (_isClosed || ct.IsCancellationRequested) return;

            var captured = FeedbackHelper.CaptureScreenBounds(targetBounds);
            if (!_isClosed)
            {
                SetScreenshot(captured);
            }
        }
        catch (OperationCanceledException)
        {
            // Diálogo cerrado durante el conteo o captura.
        }
        catch (Exception ex)
        {
            captureError = ex;
        }
        finally
        {
            if (hidden)
            {
                if (hideOwner)
                {
                    ShowWindow(ownerHwnd, SwShow);
                }
                if (!_isClosed && dlgHwnd != IntPtr.Zero)
                {
                    ShowWindow(dlgHwnd, SwShow);
                }
            }

            if (!_isClosed)
            {
                Activate();
                BtnCaptureDelayed.Content = "📷 Capturar otra ventana (3 s)";
                BtnCaptureDelayed.IsEnabled = !_isSending;
            }

            _captureCts?.Dispose();
            _captureCts = null;
            _isCapturing = false;
        }

        if (!_isClosed && captureError != null)
        {
            MessageBox.Show(this, $"No se pudo capturar la pantalla: {captureError.Message}", "Captura de pantalla",
                MessageBoxButton.OK, MessageBoxImage.Warning);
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
        if (_isSending || _isCapturing || _isClosed) return;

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
            if (_isClosed) return;

            if (ok)
            {
                string refLine = !string.IsNullOrWhiteSpace(result?.Id)
                    ? $"\n\nReferencia: {result.Id}"
                    : string.Empty;
                // Liberar _isSending antes de Close() para que OnClosing no bloquee el cierre.
                SetSendingState(false);
                MessageBox.Show(this,
                    $"¡Gracias! Tu reporte se envió correctamente.{refLine}",
                    "Reporte enviado", MessageBoxButton.OK, MessageBoxImage.Information);
                if (!_isClosed)
                {
                    DialogResult = true;
                    Close();
                }
                return;
            }

            ShowFallbackBanner(
                $"{err ?? "No se pudo enviar el reporte en este momento."}\n\nPodés reintentar o guardarlo como .zip en el Escritorio para enviarlo por otro medio.");
        }
        catch (Exception ex)
        {
            if (!_isClosed)
            {
                ShowFallbackBanner(
                    $"No se pudo enviar el reporte ({ex.Message}).\n\nPodés reintentar o guardarlo como .zip en el Escritorio.");
            }
        }
        finally
        {
            if (!_isClosed)
            {
                SetSendingState(false);
            }
            else
            {
                _isSending = false;
            }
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
        BtnCancel.IsEnabled = !sending;
        BtnCaptureDelayed.IsEnabled = !sending;
        BtnPasteImage.IsEnabled = !sending;
        BtnPickImage.IsEnabled = !sending;
        BtnClearImage.IsEnabled = !sending;
        BtnSaveZipFooter.IsEnabled = !sending;
        BtnSaveZipInline.IsEnabled = !sending;
    }
}
