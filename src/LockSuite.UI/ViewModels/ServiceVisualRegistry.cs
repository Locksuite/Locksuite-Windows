using System;
using System.Collections.Generic;
using System.Windows.Media;
using LockSuite.Core;

namespace LockSuite.UI.ViewModels;

public sealed record ServiceVisual(string BackgroundHex, string ForegroundHex, Geometry IconGeometry);

/// <summary>
/// Registro centralizado de iconos vectoriales (viewBox 24x24 estilo Material 3 / Google)
/// y colores tonales para cada aplicación permitida en la interfaz.
/// </summary>
public static class ServiceVisualRegistry
{
    public const string GoogleAccountLoginId = "google-accounts-login";
    public const string CustomSiteId = "custom-site";

    // Geometrías Material 24x24 limpias y congeladas para rendimiento óptimo en WPF
    private static readonly Geometry MailGeo = Freeze("M20,4H4C2.9,4,2,4.9,2,6v12c0,1.1,0.9,2,2,2h16c1.1,0,2-0.9,2-2V6C22,4.9,21.1,4,20,4z M20,8l-8,5L4,8V6l8,5l8-5V8z");
    private static readonly Geometry AccountKeyGeo = Freeze("M12,12c2.21,0,4-1.79,4-4s-1.79-4-4-4S8,5.79,8,8S9.79,12,12,12z M12,14c-2.67,0-8,1.34-8,4v2h9.5c-0.32-0.61-0.5-1.28-0.5-2c0-1.66,0.9-3.1,2.24-3.88C14.12,14.04,12.95,14,12,14z M19,16v-2c0-1.1-0.9-2-2-2s-2,0.9-2,2v2c-0.55,0-1,0.45-1,1v4c0,0.55,0.45,1,1,1h4c0.55,0,1-0.45,1-1v-4C20,16.45,19.55,16,19,16z M18,16h-2v-2c0-0.55,0.45-1,1-1s1,0.45,1,1V16z");
    private static readonly Geometry ChatGeo = Freeze("M20,2H4C2.9,2,2,2.9,2,4v18l4-4h14c1.1,0,2-0.9,2-2V4C22,2.9,21.1,2,20,2z M8,11H6V9h2V11z M13,11h-2V9h2V11z M18,11h-2V9h2V11z");
    private static readonly Geometry DriveGeo = Freeze("M7.71,3.5L1.15,15l3.43,6l6.55-11.5L7.71,3.5z M9.73,15L6.3,21h13.12l3.43-6H9.73z M22.28,14L15.42,2H8.58l6.86,12H22.28z");
    private static readonly Geometry DocsGeo = Freeze("M14,2H6C4.9,2,4,2.9,4,4v16c0,1.1,0.9,2,2,2h12c1.1,0,2-0.9,2-2V8L14,2z M16,18H8v-2h8V18z M16,14H8v-2h8V14z M13,9V3.5L18.5,9H13z");
    private static readonly Geometry PhotosGeo = Freeze("M21,19V5c0-1.1-0.9-2-2-2H5C3.9,3,3,3.9,3,5v14c0,1.1,0.9,2,2,2h14C20.1,21,21,20.1,21,19z M8.5,13.5l2.5,3.01L14.5,12l4.5,6H5L8.5,13.5z");
    private static readonly Geometry KeepGeo = Freeze("M9,21c0,0.55,0.45,1,1,1h4c0.55,0,1-0.45,1-1v-1H9V21z M12,2C8.14,2,5,5.14,5,9c0,2.38,1.19,4.47,3,5.74V17c0,0.55,0.45,1,1,1h6c0.55,0,1-0.45,1-1v-2.26c1.81-1.27,3-3.36,3-5.74C19,5.14,15.86,2,12,2z");
    private static readonly Geometry CalendarGeo = Freeze("M19,4h-1V2h-2v2H8V2H6v2H5C3.89,4,3.01,4.9,3.01,6L3,20c0,1.1,0.89,2,2,2h14c1.1,0,2-0.9,2-2V6C21,4.9,20.1,4,19,4z M19,20H5V10h14V20z M7,12h5v5H7V12z");
    private static readonly Geometry ContactsGeo = Freeze("M12,12c2.21,0,4-1.79,4-4s-1.79-4-4-4S8,5.79,8,8S9.79,12,12,12z M12,14c-2.67,0-8,1.34-8,4v2h16v-2C20,15.34,14.67,14,12,14z");
    private static readonly Geometry VideoGeo = Freeze("M17,10.5V7c0-0.55-0.45-1-1-1H4C3.45,6,3,6.45,3,7v10c0,0.55,0.45,1,1,1h12c0.55,0,1-0.45,1-1v-3.5l4,4v-11L17,10.5z");
    private static readonly Geometry TranslateGeo = Freeze("M12.87,15.07l-2.54-2.51l0.03-0.03c1.74-1.94,2.98-4.17,3.71-6.53H17V4h-7V2H8v2H1v1.99h11.17C11.5,7.92,10.44,9.75,9,11.35C8.07,10.32,7.3,9.19,6.69,8h-2c0.73,1.63,1.73,3.17,2.98,4.56l-5.09,5.02L4,19l5-5l3.11,3.11L12.87,15.07z M18.5,10h-2L12,22h2l1.12-3h4.75L21,22h2L18.5,10z M15.88,17l1.62-4.33L19.12,17H15.88z");
    private static readonly Geometry BookGeo = Freeze("M18,2H6C4.9,2,4,2.9,4,4v16c0,1.1,0.9,2,2,2h12c1.1,0,2-0.9,2-2V4C20,2.9,19.1,2,18,2z M6,4h5v8l-2.5-1.5L6,12V4z");
    private static readonly Geometry LibraryGeo = Freeze("M4,6H2v14c0,1.1,0.9,2,2,2h14v-2H4V6z M20,2H8C6.9,2,6,2.9,6,4v12c0,1.1,0.9,2,2,2h12c1.1,0,2-0.9,2-2V4C22,2.9,21.1,2,20,2z M19,11h-4v4h-2v-4H9V9h4V5h2v4h4V11z");
    private static readonly Geometry AudioGeo = Freeze("M12,3c-4.97,0-9,4.03-9,9v7c0,1.1,0.9,2,2,2h4v-8H5v-1c0-3.87,3.13-7,7-7s7,3.13,7,7v1h-4v8h4c1.1,0,2-0.9,2-2v-7C21,7.03,16.97,3,12,3z");
    private static readonly Geometry ArchiveGeo = Freeze("M4,10v7h3v-7H4z M10,10v7h3v-7H10z M2,22h19v-3H2V22z M16,10v7h3v-7H16z M11.5,1L2,6v2h19V6L11.5,1z");
    private static readonly Geometry ClockGeo = Freeze("M11.99,2C6.47,2,2,6.48,2,12s4.47,10,9.99,10C17.52,22,22,17.52,22,12S17.52,2,11.99,2z M12,20c-4.42,0-8-3.58-8-8s3.58-8,8-8s8,3.58,8,8S16.42,20,12,20z M12.5,7H11v6l5.25,3.15l0.75-1.23l-4.5-2.67V7z");
    private static readonly Geometry ForumGeo = Freeze("M21,6h-2v9H6v2c0,0.55,0.45,1,1,1h11l4,4V7C22,6.45,21.55,6,21,6z M17,12V3c0-0.55-0.45-1-1-1H3C2.45,2,2,2.45,2,3v14l4-4h10C16.55,13,17,12.55,17,12z");
    private static readonly Geometry NewsGeo = Freeze("M20,3H4C2.9,3,2,3.9,2,5v14c0,1.1,0.9,2,2,2h16c1.1,0,2-0.9,2-2V5C22,3.9,21.1,3,20,3z M11,17H5v-6h6V17z M19,17h-6v-2h6V17z M19,13h-6v-2h6V13z M19,9H5V7h14V9z");
    private static readonly Geometry PaymentGeo = Freeze("M20,4H4C2.89,4,2.01,4.89,2.01,6L2,18c0,1.11,0.89,2,2,2h16c1.11,0,2-0.89,2-2V6C22,4.89,21.11,4,20,4z M20,18H4v-6h16V18z M20,8H4V6h16V8z");
    private static readonly Geometry ReceiptGeo = Freeze("M19.5,3.5L18,2l-1.5,1.5L15,2l-1.5,1.5L12,2l-1.5,1.5L9,2L7.5,3.5L6,2v14H3v3c0,1.66,1.34,3,3,3h12c1.66,0,3-1.34,3-3V2L19.5,3.5z M15,20H6c-0.55,0-1-0.45-1-1v-1h10V20z M19,19c0,0.55-0.45,1-1,1s-1-0.45-1-1v-3H8V5h11V19z M9,7h9v2H9V7z M9,11h9v2H9V11z");
    private static readonly Geometry BadgeGeo = Freeze("M20,7h-5V4c0-1.1-0.9-2-2-2h-2C9.9,2,9,2.9,9,4v3H4C2.9,7,2,7.9,2,9v11c0,1.1,0.9,2,2,2h16c1.1,0,2-0.9,2-2V9C22,7.9,21.1,7,20,7z M11,4h2v5h-2V4z M12,12c1.38,0,2.5,1.12,2.5,2.5S13.38,17,12,17s-2.5-1.12-2.5-2.5S10.62,12,12,12z M17,20H7v-0.5c0-1.66,3.33-2.5,5-2.5s5,0.84,5,2.5V20z");
    private static readonly Geometry GlobeGeo = Freeze("M12,2C6.48,2,2,6.48,2,12s4.48,10,10,10s10-4.48,10-10S17.52,2,12,2z M11,19.93c-3.95-0.49-7-3.85-7-7.93c0-0.62,0.08-1.21,0.21-1.79L9,15v1c0,1.1,0.9,2,2,2V19.93z M17.9,17.39c-0.26-0.81-1-1.39-1.9-1.39h-1v-3c0-0.55-0.45-1-1-1H8v-2h2c0.55,0,1-0.45,1-1V7h2c1.1,0,2-0.9,2-2v-0.41c2.93,1.19,5,4.06,5,7.41C20,14.08,19.2,15.97,17.9,17.39z");
    private static readonly Geometry RadioGeo = Freeze("M3.24,6.15C2.51,6.43,2,7.17,2,8v12c0,1.1,0.89,2,2,2h16c1.11,0,2-0.9,2-2V8c0-1.11-0.89-2-2-2H8.3l8.26-3.34L15.88,1L3.24,6.15z M7,20c-1.66,0-3-1.34-3-3s1.34-3,3-3s3,1.34,3,3S8.66,20,7,20z M20,12h-2v-2h-2v2H4V8h16V12z");
    private static readonly Geometry ShieldGeo = Freeze("M12,1L3,5v6c0,5.55,3.84,10.74,9,12c5.16-1.26,9-6.45,9-12V5L12,1z");
    private static readonly Geometry BlockGeo = Freeze("M12,2C6.48,2,2,6.48,2,12s4.48,10,10,10s10-4.48,10-10S17.52,2,12,2z M4,12c0-4.42,3.58-8,8-8c1.85,0,3.55,0.63,4.9,1.69L5.69,16.9C4.63,15.55,4,13.85,4,12z M12,20c-1.85,0-3.55-0.63-4.9-1.69L18.31,7.1C19.37,8.45,20,10.15,20,12C20,16.42,16.42,20,12,20z");

    private static readonly Dictionary<string, ServiceVisual> Map = new(StringComparer.OrdinalIgnoreCase)
    {
        [Presets.IdGmail] = new("#FCE8E6", "#D93025", MailGeo),
        [GoogleAccountLoginId] = new("#E8F0FE", "#1A73E8", AccountKeyGeo),
        [Presets.IdGoogleChat] = new("#E6F4EA", "#1E8E3E", ChatGeo),
        [Presets.IdGoogleDrive] = new("#FEF7E0", "#E37400", DriveGeo),
        [Presets.IdGoogleDocs] = new("#E8F0FE", "#1967D2", DocsGeo),
        [Presets.IdGooglePhotos] = new("#F3E8FD", "#8430CE", PhotosGeo),
        [Presets.IdGoogleKeep] = new("#FEF7E0", "#F29900", KeepGeo),
        [Presets.IdGoogleCalendar] = new("#E8F0FE", "#1A73E8", CalendarGeo),
        [Presets.IdGoogleContacts] = new("#E4F7FB", "#007B83", ContactsGeo),
        [Presets.IdGoogleMeet] = new("#E6F4EA", "#00897B", VideoGeo),
        [Presets.IdGoogleTranslate] = new("#E8F0FE", "#1A73E8", TranslateGeo),
        [Presets.IdZoom] = new("#E8F0FE", "#0B5CFF", VideoGeo),
        [Presets.IdSefaria] = new("#E8EAF6", "#283593", BookGeo),
        [Presets.IdHebrewBooks] = new("#EFEBE9", "#5D4037", LibraryGeo),
        [Presets.IdAlHaTorah] = new("#E0F2F1", "#00695C", BookGeo),
        [Presets.IdKolHalashon] = new("#E8F0FE", "#1967D2", AudioGeo),
        [Presets.IdOtzar] = new("#FFF8E1", "#B06000", ArchiveGeo),
        [Presets.IdHebcal] = new("#E8F5E9", "#2E7D32", CalendarGeo),
        [Presets.IdMyZmanim] = new("#FFF3E0", "#E65100", ClockGeo),
        [Presets.IdProg] = new("#E8F0FE", "#1565C0", ForumGeo),
        [Presets.IdMitmachim] = new("#EDE7F6", "#5E35B1", ForumGeo),
        [Presets.IdKore] = new("#E0F7FA", "#00838F", NewsGeo),
        [Presets.IdJdn] = new("#FCE8E6", "#C5221F", NewsGeo),
        [Presets.IdEmess] = new("#E8F0FE", "#0B57D0", RadioGeo),
        [Presets.IdMercadoPago] = new("#E3F2FD", "#0288D1", PaymentGeo),
        [Presets.IdArca] = new("#E8EAF6", "#3949AB", ReceiptGeo),
        [Presets.IdMiArgentina] = new("#E1F5FE", "#0277BD", BadgeGeo),
        [CustomSiteId] = new("#F1F3F4", "#3C4043", GlobeGeo),
    };

    public static ServiceVisual GetForId(string? id, bool blocks = false)
    {
        if (blocks) return new ServiceVisual("#FCE8E6", "#C5221F", BlockGeo);
        if (!string.IsNullOrWhiteSpace(id) && Map.TryGetValue(id, out var visual)) return visual;
        return new ServiceVisual("#EFF3F8", "#444746", ShieldGeo);
    }

    private static Geometry Freeze(string pathData)
    {
        var g = Geometry.Parse(pathData);
        if (g.CanFreeze) g.Freeze();
        return g;
    }
}
