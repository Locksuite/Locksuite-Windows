using System;
using System.Collections.Generic;
using System.Linq;

namespace LockSuite.Core;

/// <summary>
/// Definición inmutable de una extensión de navegador aprobada y auditada para LockSuite.
/// Se instala únicamente por política del sistema (ExtensionInstallForcelist / Firefox Install)
/// usando los endpoints de actualización ya permitidos, sin abrir las tiendas web completas.
/// </summary>
public sealed class BrowserExtensionDefinition
{
    public string Id { get; init; } = "";
    public int PolicySlot { get; init; }
    public string Name { get; init; } = "";
    public string StoreName { get; init; } = "";
    public string ShortTag { get; init; } = "";
    public string Summary { get; init; } = "";
    public string KosherNote { get; init; } = "";
    public string SupportedBrowsersSummary { get; init; } = "";
    public string? SetupInstructions { get; init; }
    public string? ChromeExtensionId { get; init; }
    public string? EdgeExtensionId { get; init; }
    public string? FirefoxExtensionId { get; init; }
    public string? FirefoxInstallUrl { get; init; }
    public bool DefaultEnabled { get; init; }

    public bool SupportsChrome => !string.IsNullOrWhiteSpace(ChromeExtensionId);
    public bool SupportsEdgeStore => !string.IsNullOrWhiteSpace(EdgeExtensionId);
    public bool SupportsFirefox => !string.IsNullOrWhiteSpace(FirefoxInstallUrl);

    public string? ChromeDetailsUrl => string.IsNullOrWhiteSpace(ChromeExtensionId)
        ? null
        : $"chrome://extensions/?id={ChromeExtensionId}";
}

/// <summary>
/// Catálogo curado de extensiones kosher aprobadas por LockSuite.
/// </summary>
public static class ExtensionsCatalog
{
    public const string ChromeWebStoreUpdateUrl = "https://clients2.google.com/service/update2/crx";
    public const string EdgeAddonsUpdateUrl = "https://edge.microsoft.com/extensionwebstorebase/v1/crx";

    /// <summary>
    /// Ranura fija usada por el instalador para "Don't track me Google" (9051).
    /// Las extensiones opcionales de este catálogo empiezan en 9052 para no pisarla.
    /// </summary>
    public const int ReservedInstallerSlot = 9051;

    public const string IdBypassGoogleRedirect = "bypass-google-redirect";
    public const string IdGoogleChatVideoFixer = "google-chat-video-fixer";
    public const string IdTampermonkey = "tampermonkey";
    public const string IdGoogleChatAudioSpeed = "google-chat-audio-speed";
    public const string IdGoogleChatAudioDownloader = "google-chat-audio-downloader";

    public static IReadOnlyList<BrowserExtensionDefinition> Catalog { get; } = new[]
    {
        new BrowserExtensionDefinition
        {
            Id = IdBypassGoogleRedirect,
            PolicySlot = 9052,
            Name = "Abrir enlaces de Google (google.com/url)",
            StoreName = "Bypass Google Redirect Notice",
            ShortTag = "Recomendada",
            Summary = "Desenvuelve y redirige automáticamente enlaces tipo google.com/url?q=... (muy comunes en Google Chat o mails) directo al destino permitido (por ejemplo Google Drive) sin intentar abrir google.com.",
            KosherNote = "Auditada (v1.0.4, 23 líneas locales): solo lee parámetros q/url/imgurl cuando la pestaña apunta a google.*/url o /imgres. Sin red externa ni seguimiento; no abre el buscador de Google.",
            SupportedBrowsersSummary = "Chrome, Brave y Firefox (en Edge solo en equipos con dominio empresarial)",
            ChromeExtensionId = "cebdpiiapajkceonikbjoikdchpnbdid",
            FirefoxExtensionId = "{919d395c-f1ab-4f6d-a76e-2ee2a60efa6e}",
            FirefoxInstallUrl = "https://addons.mozilla.org/firefox/downloads/latest/bypass-google-redirect-notice/latest.xpi",
            DefaultEnabled = true
        },
        new BrowserExtensionDefinition
        {
            Id = IdGoogleChatVideoFixer,
            PolicySlot = 9053,
            Name = "Reproductor de videos en Google Chat",
            StoreName = "Google Chat Video Fixer for Netfree Users",
            ShortTag = "Google Chat",
            Summary = "Soluciona la reproducción de videos dentro de Google Chat y Gmail para que carguen mediante descarga directa permitida en lugar del reproductor bloqueado de YouTube/googlevideo.",
            KosherNote = "Auditada (v1.4.0, pensada para usuarios de NetFree): reglas locales sobre chat.google.com, mail.google.com y chat.usercontent.google.com. No habilita YouTube ni abre sitios externos.",
            SupportedBrowsersSummary = "Google Chrome y Brave",
            ChromeExtensionId = "ahgchfildmecmnfbggkpkddmpcknmabb",
            DefaultEnabled = false
        },
        new BrowserExtensionDefinition
        {
            Id = IdTampermonkey,
            PolicySlot = 9054,
            Name = "Tampermonkey (scripts de usuario)",
            StoreName = "Tampermonkey",
            ShortTag = "Avanzada",
            Summary = "Gestor de scripts de usuario (userscripts) para aplicar pequeñas mejoras o automatizaciones locales sobre páginas que ya tenés permitidas.",
            KosherNote = "Versión oficial MV3 (v5.5.1). LockSuite mantiene bloqueadas las tiendas externas: los scripts solo se ejecutan dentro de los sitios permitidos por tu filtro.",
            SupportedBrowsersSummary = "Chrome, Microsoft Edge, Brave y Firefox",
            SetupInstructions = "Importante tras agregarla: en Chrome/Brave/Edge tenés que abrir Detalles de Tampermonkey y activar manualmente «Permitir secuencias de comandos de usuario» (o «Modo desarrollador» en versiones anteriores) para que los scripts puedan ejecutarse.",
            ChromeExtensionId = "dhdgffkkebhmkfjojejmpbldmpobfkfo",
            EdgeExtensionId = "iikmkjmpaadaobahmlepeloendndfphd",
            FirefoxExtensionId = "firefox@tampermonkey.net",
            FirefoxInstallUrl = "https://addons.mozilla.org/firefox/downloads/latest/tampermonkey/latest.xpi",
            DefaultEnabled = false
        },
        new BrowserExtensionDefinition
        {
            Id = IdGoogleChatAudioSpeed,
            PolicySlot = 9055,
            Name = "Velocidad de audio en Google Chat",
            StoreName = "Google Chat Audio Speed Controller",
            ShortTag = "Google Chat",
            Summary = "Agrega controles rápidos para escuchar notas de voz y audios de Google Chat (y Gmail) a mayor velocidad (1x, 1.5x, 2x).",
            KosherNote = "Auditada (v2.1): solo pide almacenamiento local (storage) y opera en chat.google.com y mail.google.com. Sin conexiones externas ni analítica.",
            SupportedBrowsersSummary = "Google Chrome y Brave",
            ChromeExtensionId = "ofaeedebgnaobendiaoeokkbedgpnibc",
            DefaultEnabled = false
        },
        new BrowserExtensionDefinition
        {
            Id = IdGoogleChatAudioDownloader,
            PolicySlot = 9056,
            Name = "Descargar audio de Google Chat",
            StoreName = "הורדת אודיו מגוגל צ'אט (Google Chat Audio Downloader)",
            ShortTag = "Google Chat",
            Summary = "Añade un botón de descarga («⬇ הורד שמע») junto a cada mensaje de voz en Google Chat y en el chat integrado de Gmail.",
            KosherNote = "Auditada (v1.0): no solicita permisos adicionales (permissions vacío) ni realiza conexiones externas; solo añade el botón de descarga local.",
            SupportedBrowsersSummary = "Google Chrome y Brave",
            ChromeExtensionId = "neopkjnhhhekdnncampfkeckjjljechi",
            DefaultEnabled = false
        }
    };

    private static readonly Dictionary<string, BrowserExtensionDefinition> ById =
        Catalog.ToDictionary(e => e.Id, StringComparer.OrdinalIgnoreCase);

    public static BrowserExtensionDefinition? Find(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return null;
        return ById.TryGetValue(id.Trim(), out var def) ? def : null;
    }

    public static List<string> DefaultEnabledIds()
        => Catalog.Where(e => e.DefaultEnabled).Select(e => e.Id).ToList();

    /// <summary>
    /// Filtra desconocidos/duplicados y devuelve los IDs habilitados en el orden canónico del catálogo.
    /// </summary>
    public static List<string> NormalizeEnabledIds(IEnumerable<string>? ids)
    {
        if (ids is null) return new List<string>();
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in ids)
        {
            var def = Find(raw);
            if (def is not null)
            {
                set.Add(def.Id);
            }
        }
        return Catalog.Where(e => set.Contains(e.Id)).Select(e => e.Id).ToList();
    }
}
