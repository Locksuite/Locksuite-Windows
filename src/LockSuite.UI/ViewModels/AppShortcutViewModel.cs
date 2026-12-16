using System.Windows.Media;

namespace LockSuite.UI.ViewModels;

/// <summary>
/// Elemento mostrable en la pantalla de inicio del usuario: representa una aplicación o sitio web
/// permitido listo para abrir con un clic en el navegador.
/// </summary>
public sealed class AppShortcutViewModel : ViewModelBase
{
    public string Key { get; init; } = "";
    public string Title { get; init; } = "";
    public string Subtitle { get; init; } = "";
    public string BadgeText { get; init; } = "";
    public bool HasBadge => !string.IsNullOrEmpty(BadgeText);
    public string Url { get; init; } = "";
    public string TooltipText { get; init; } = "";
    public bool IsHighlighted { get; init; }

    public string VisualBackground { get; init; } = "#E8F0FE";
    public string VisualForeground { get; init; } = "#1A73E8";
    public Geometry VisualGeometry { get; init; } = ServiceVisualRegistry.GetForId(ServiceVisualRegistry.CustomSiteId).IconGeometry;

    public static AppShortcutViewModel FromPresetPack(PackViewModel pack)
    {
        var visual = ServiceVisualRegistry.GetForId(pack.Id);
        return new AppShortcutViewModel
        {
            Key = pack.Id ?? pack.Name,
            Title = pack.Title,
            Subtitle = pack.Description,
            Url = pack.OpenUrl,
            TooltipText = string.IsNullOrWhiteSpace(pack.Notice)
                ? $"Abrir {pack.Title} ({pack.OpenUrl})"
                : $"{pack.OpenUrl}\n\nNota: {pack.Notice}",
            VisualBackground = visual.BackgroundHex,
            VisualForeground = visual.ForegroundHex,
            VisualGeometry = visual.IconGeometry
        };
    }

    public static AppShortcutViewModel GoogleAccountLoginShortcut(bool gmailEnabled = true)
    {
        var visual = ServiceVisualRegistry.GetForId(ServiceVisualRegistry.GoogleAccountLoginId);
        const string url = "https://accounts.google.com/";
        return new AppShortcutViewModel
        {
            Key = ServiceVisualRegistry.GoogleAccountLoginId,
            Title = gmailEnabled
                ? "Abrir Mail si no está abierta la cuenta"
                : "Iniciar sesión en Google (cuenta)",
            Subtitle = gmailEnabled
                ? "Iniciá sesión en accounts.google.com primero para entrar a Gmail, Drive, Docs o cualquier app de Google."
                : "Iniciá sesión en accounts.google.com primero para entrar a Drive, Docs o cualquier app de Google habilitada.",
            BadgeText = "Iniciar sesión Google",
            Url = url,
            TooltipText = "Abre accounts.google.com para iniciar sesión en cualquier app de Google cuando todavía no hay cuenta abierta (evita que redirija a Workspace).",
            IsHighlighted = true,
            VisualBackground = visual.BackgroundHex,
            VisualForeground = visual.ForegroundHex,
            VisualGeometry = visual.IconGeometry
        };
    }

    public static AppShortcutViewModel FromCustomDomain(string host, string packName)
    {
        var visual = ServiceVisualRegistry.GetForId(ServiceVisualRegistry.CustomSiteId);
        string url = $"https://{host}/";
        return new AppShortcutViewModel
        {
            Key = $"custom:{host}",
            Title = host,
            Subtitle = $"Sitio permitido ({packName})",
            Url = url,
            TooltipText = $"Abrir {url}",
            VisualBackground = visual.BackgroundHex,
            VisualForeground = visual.ForegroundHex,
            VisualGeometry = visual.IconGeometry
        };
    }
}
