using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media.Imaging;
using LockSuite.Core;

namespace LockSuite.UI.Helpers;

public sealed class EncodedFeedbackImage
{
    public required byte[] Bytes { get; init; }
    public required string Base64 { get; init; }
    public required string Extension { get; init; }
    public required BitmapImage Preview { get; init; }
    public int Width { get; init; }
    public int Height { get; init; }
}

/// <summary>
/// Captura, reescala y comprime imágenes de pantalla para que entren cómodamente dentro del
/// límite IPC del servicio (<see cref="IpcConstants.MaxRequestLineChars"/>) y genera respaldo .zip local.
/// </summary>
public static class FeedbackHelper
{
    public const int MaxEncodedImageBytes = 120_000;
    private const int MaxInitialWidth = 1600;
    private const int MaxInitialHeight = 1000;

    public static EncodedFeedbackImage CaptureScreenForWindow(Window? targetWindow)
        => CaptureScreenBounds(ResolveTargetMonitorBounds(targetWindow));

    public static EncodedFeedbackImage CaptureScreenBounds(Rectangle bounds)
    {
        IntPtr prevDpiCtx = IntPtr.Zero;
        try
        {
            try { prevDpiCtx = SetThreadDpiAwarenessContext(DpiAwarenessContextPerMonitorAwareV2); }
            catch { /* OS sin SetThreadDpiAwarenessContext: continúa con el contexto actual */ }

            using var raw = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format24bppRgb);
            using (var g = Graphics.FromImage(raw))
            {
                g.CopyFromScreen(bounds.Location, System.Drawing.Point.Empty, bounds.Size, CopyPixelOperation.SourceCopy);
            }

            return EncodeBitmap(raw);
        }
        finally
        {
            if (prevDpiCtx != IntPtr.Zero)
            {
                try { SetThreadDpiAwarenessContext(prevDpiCtx); } catch { }
            }
        }
    }

    public static EncodedFeedbackImage? TryFromClipboard()
    {
        if (!Clipboard.ContainsImage())
        {
            return null;
        }

        BitmapSource? source = Clipboard.GetImage();
        if (source == null)
        {
            return null;
        }

        using var ms = new MemoryStream();
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(source));
        encoder.Save(ms);
        ms.Position = 0;

        using var bmp = new Bitmap(ms);
        return EncodeBitmap(bmp);
    }

    public static EncodedFeedbackImage FromImageFile(string filePath)
    {
        using var bmp = new Bitmap(filePath);
        return EncodeBitmap(bmp);
    }

    public static EncodedFeedbackImage EncodeBitmap(Bitmap source, int maxBytes = MaxEncodedImageBytes)
    {
        using Bitmap initial = ScaleToFit(source, MaxInitialWidth, MaxInitialHeight);
        var (bytes, ext, w, h) = EncodeWithinBudget(initial, maxBytes);

        return new EncodedFeedbackImage
        {
            Bytes = bytes,
            Base64 = Convert.ToBase64String(bytes),
            Extension = ext,
            Preview = CreatePreview(bytes),
            Width = w,
            Height = h
        };
    }

    private static (byte[] Bytes, string Ext, int Width, int Height) EncodeWithinBudget(Bitmap bmp, int maxBytes)
    {
        byte[] png = EncodePng(bmp);
        if (png.Length <= maxBytes)
        {
            return (png, ".png", bmp.Width, bmp.Height);
        }

        byte[] bestBytes = png;
        string bestExt = ".png";
        int bestW = bmp.Width;
        int bestH = bmp.Height;

        int[] baseQualities = { 84, 72, 60, 48 };
        foreach (int q in baseQualities)
        {
            byte[] jpg = EncodeJpeg(bmp, q);
            if (jpg.Length < bestBytes.Length)
            {
                bestBytes = jpg;
                bestExt = ".jpg";
                bestW = bmp.Width;
                bestH = bmp.Height;
            }
            if (jpg.Length <= maxBytes)
            {
                return (jpg, ".jpg", bmp.Width, bmp.Height);
            }
        }

        // Reducir escala y calidad progresivamente hasta garantizar <= maxBytes.
        double scale = 0.75;
        int[] scaledQualities = { 65, 50, 35, 22, 15 };
        for (int step = 0; step < 8; step++)
        {
            int targetW = Math.Max(240, (int)Math.Round(bmp.Width * scale));
            int targetH = Math.Max(135, (int)Math.Round(bmp.Height * scale));
            using var scaled = ScaleToFit(bmp, targetW, targetH);

            foreach (int q in scaledQualities)
            {
                byte[] jpg = EncodeJpeg(scaled, q);
                if (jpg.Length < bestBytes.Length)
                {
                    bestBytes = jpg;
                    bestExt = ".jpg";
                    bestW = scaled.Width;
                    bestH = scaled.Height;
                }
                if (jpg.Length <= maxBytes)
                {
                    return (jpg, ".jpg", scaled.Width, scaled.Height);
                }
            }

            if (targetW <= 240 && targetH <= 135) break;
            scale *= 0.75;
        }

        return (bestBytes, bestExt, bestW, bestH);
    }

    private static Bitmap ScaleToFit(Bitmap source, int maxWidth, int maxHeight)
    {
        double ratioX = (double)maxWidth / source.Width;
        double ratioY = (double)maxHeight / source.Height;
        double ratio = Math.Min(1.0, Math.Min(ratioX, ratioY));

        int w = Math.Max(1, (int)Math.Round(source.Width * ratio));
        int h = Math.Max(1, (int)Math.Round(source.Height * ratio));

        var dest = new Bitmap(w, h, PixelFormat.Format24bppRgb);
        using (var g = Graphics.FromImage(dest))
        {
            g.Clear(Color.White);
            g.CompositingQuality = CompositingQuality.HighQuality;
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.SmoothingMode = SmoothingMode.HighQuality;
            g.DrawImage(source, 0, 0, w, h);
        }
        return dest;
    }

    private static byte[] EncodePng(Bitmap bmp)
    {
        using var ms = new MemoryStream();
        bmp.Save(ms, ImageFormat.Png);
        return ms.ToArray();
    }

    private static byte[] EncodeJpeg(Bitmap bmp, int quality)
    {
        using var ms = new MemoryStream();
        var jpegCodec = ImageCodecInfo.GetImageEncoders()
            .FirstOrDefault(c => c.FormatID == ImageFormat.Jpeg.Guid);
        if (jpegCodec == null)
        {
            bmp.Save(ms, ImageFormat.Jpeg);
            return ms.ToArray();
        }

        using var encParams = new EncoderParameters(1);
        encParams.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, (long)quality);
        bmp.Save(ms, jpegCodec, encParams);
        return ms.ToArray();
    }

    private static BitmapImage CreatePreview(byte[] imageBytes)
    {
        using var ms = new MemoryStream(imageBytes);
        var bi = new BitmapImage();
        bi.BeginInit();
        bi.CacheOption = BitmapCacheOption.OnLoad;
        bi.StreamSource = ms;
        bi.EndInit();
        bi.Freeze();
        return bi;
    }

    private static readonly IntPtr DpiAwarenessContextPerMonitorAwareV2 = new(-4);
    private const uint MonitorDefaultToPrimary = 1;
    private const uint MonitorDefaultToNearest = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MonitorInfo
    {
        public uint cbSize;
        public NativeRect rcMonitor;
        public NativeRect rcWork;
        public uint dwFlags;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr SetThreadDpiAwarenessContext(IntPtr dpiContext);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromPoint(NativePoint pt, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MonitorInfo lpmi);

    public static Rectangle ResolveTargetMonitorBounds(Window? window)
    {
        try
        {
            IntPtr hwnd = window != null ? new WindowInteropHelper(window).Handle : IntPtr.Zero;
            IntPtr hMon = hwnd != IntPtr.Zero
                ? MonitorFromWindow(hwnd, MonitorDefaultToNearest)
                : MonitorFromPoint(new NativePoint { X = 0, Y = 0 }, MonitorDefaultToPrimary);

            if (hMon != IntPtr.Zero)
            {
                var info = new MonitorInfo { cbSize = (uint)Marshal.SizeOf<MonitorInfo>() };
                if (GetMonitorInfo(hMon, ref info))
                {
                    int w = info.rcMonitor.Right - info.rcMonitor.Left;
                    int h = info.rcMonitor.Bottom - info.rcMonitor.Top;
                    if (w > 0 && h > 0)
                    {
                        return new Rectangle(info.rcMonitor.Left, info.rcMonitor.Top, w, h);
                    }
                }
            }
        }
        catch
        {
            // Fallback a WinForms Screen
        }

        var fallback = System.Windows.Forms.Screen.PrimaryScreen
            ?? System.Windows.Forms.Screen.AllScreens.First();
        return fallback.Bounds;
    }

    public static string SaveOfflineZipReport(
        FeedbackRequestDto request,
        EncodedFeedbackImage? screenshot,
        string? outputDirectory = null)
    {
        string dir = string.IsNullOrWhiteSpace(outputDirectory)
            ? Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)
            : outputDirectory;
        if (string.IsNullOrWhiteSpace(dir))
        {
            dir = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        }
        Directory.CreateDirectory(dir);

        string baseName = $"LockSuite-Reporte-{DateTime.Now:yyyyMMdd-HHmmss}";
        string zipPath = Path.Combine(dir, baseName + ".zip");

        FileStream? fs = null;
        for (int attempt = 0; attempt < 100; attempt++)
        {
            string candidate = attempt == 0
                ? zipPath
                : Path.Combine(dir, $"{baseName}-{attempt}.zip");
            try
            {
                fs = new FileStream(candidate, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                zipPath = candidate;
                break;
            }
            catch (IOException) when (attempt < 99)
            {
                // Evita sobrescribir un archivo creado dentro del mismo segundo.
            }
        }

        if (fs == null)
        {
            throw new IOException("No se pudo crear un archivo de reporte único.");
        }

        using (fs)
        using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
        {
            var textEntry = zip.CreateEntry("reporte.txt", CompressionLevel.Optimal);
            using (var writer = new StreamWriter(textEntry.Open(), new UTF8Encoding(false)))
            {
                writer.WriteLine("LockSuite Windows - Reporte de Error (Respaldo Offline)");
                writer.WriteLine("========================================================");
                writer.WriteLine($"Fecha local: {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
                writer.WriteLine($"Versión UI: {request.AppVersion ?? "-"}");
                writer.WriteLine($"SO: {request.OsVersion ?? Environment.OSVersion.VersionString}");
                writer.WriteLine($"Contacto: {(string.IsNullOrWhiteSpace(request.Contact) ? "No indicado" : request.Contact)}");
                writer.WriteLine();
                writer.WriteLine("Descripción del usuario:");
                writer.WriteLine("------------------------");
                writer.WriteLine(request.Message);
                if (!string.IsNullOrWhiteSpace(request.ClientDiagnostics))
                {
                    writer.WriteLine();
                    writer.WriteLine("Diagnóstico:");
                    writer.WriteLine("------------");
                    writer.WriteLine(request.ClientDiagnostics);
                }
            }

            if (screenshot != null && screenshot.Bytes.Length > 0)
            {
                var imgEntry = zip.CreateEntry("captura" + screenshot.Extension, CompressionLevel.Optimal);
                using var imgStream = imgEntry.Open();
                imgStream.Write(screenshot.Bytes, 0, screenshot.Bytes.Length);
            }
        }

        return zipPath;
    }
}
