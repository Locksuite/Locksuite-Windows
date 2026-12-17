using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using LockSuite.Core;
using Xunit;

namespace LockSuite.Core.Tests;

public class ExtensionsCatalogTests
{
    private static readonly Regex ChromeIdRegex = new("^[a-p]{32}$", RegexOptions.Compiled);

    [Fact]
    public void Catalog_ContainsAllElevenApprovedExtensions_WithValidIdsUniqueSlotsAndIcons()
    {
        Assert.Equal(11, ExtensionsCatalog.Catalog.Count);

        var ids = ExtensionsCatalog.Catalog.Select(e => e.Id).ToList();
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.OrdinalIgnoreCase).Count());

        var slots = ExtensionsCatalog.Catalog.Select(e => e.PolicySlot).ToList();
        Assert.Equal(slots.Count, slots.Distinct().Count());
        Assert.All(slots, s => Assert.True(s > ExtensionsCatalog.ReservedInstallerSlot, $"Ranura inválida {s}"));

        foreach (var ext in ExtensionsCatalog.Catalog)
        {
            Assert.False(string.IsNullOrWhiteSpace(ext.Name));
            Assert.False(string.IsNullOrWhiteSpace(ext.Summary));
            Assert.False(string.IsNullOrWhiteSpace(ext.KosherNote));
            Assert.NotNull(ext.ChromeExtensionId);
            Assert.Matches(ChromeIdRegex, ext.ChromeExtensionId!);
        }

        Assert.Equal("cebdpiiapajkceonikbjoikdchpnbdid", ExtensionsCatalog.Find(ExtensionsCatalog.IdBypassGoogleRedirect)!.ChromeExtensionId);
        Assert.Equal("ghbmnnjooekpmoecnnnilnnbdlolhkhi", ExtensionsCatalog.Find(ExtensionsCatalog.IdGoogleDocsOffline)!.ChromeExtensionId);
        Assert.Equal("aapbdbdomjkkjkaonfhkkikfgjllcleb", ExtensionsCatalog.Find(ExtensionsCatalog.IdGoogleTranslate)!.ChromeExtensionId);
        Assert.Equal("ahgchfildmecmnfbggkpkddmpcknmabb", ExtensionsCatalog.Find(ExtensionsCatalog.IdGoogleChatVideoFixer)!.ChromeExtensionId);
        Assert.Equal("ofaeedebgnaobendiaoeokkbedgpnibc", ExtensionsCatalog.Find(ExtensionsCatalog.IdGoogleChatAudioSpeed)!.ChromeExtensionId);
        Assert.Equal("neopkjnhhhekdnncampfkeckjjljechi", ExtensionsCatalog.Find(ExtensionsCatalog.IdGoogleChatAudioDownloader)!.ChromeExtensionId);
        Assert.Equal("hdnmjglleigmhhmfmhhggjhnidbbfood", ExtensionsCatalog.Find(ExtensionsCatalog.IdProgPlayer)!.ChromeExtensionId);
        Assert.Equal("eimadpbcbfnmbkopoojfekhnkhdbieeh", ExtensionsCatalog.Find(ExtensionsCatalog.IdDarkReader)!.ChromeExtensionId);
        Assert.Equal("ddkjiahejlhfcafbddmgiahcphecmpfh", ExtensionsCatalog.Find(ExtensionsCatalog.IdUBlockOriginLite)!.ChromeExtensionId);
        Assert.Equal("fdpohaocaechififmbbbbbknoalclacl", ExtensionsCatalog.Find(ExtensionsCatalog.IdGoFullPage)!.ChromeExtensionId);
        Assert.Equal("dhdgffkkebhmkfjojejmpbldmpobfkfo", ExtensionsCatalog.Find(ExtensionsCatalog.IdTampermonkey)!.ChromeExtensionId);

        Assert.Equal(new[] { ExtensionsCatalog.IdBypassGoogleRedirect }, ExtensionsCatalog.DefaultEnabledIds());
    }

    [Fact]
    public void DarkReaderAndUBlockOriginLite_HaveVerifiedEdgeAndFirefoxMetadata()
    {
        var darkReader = ExtensionsCatalog.Find(ExtensionsCatalog.IdDarkReader);
        Assert.NotNull(darkReader);
        Assert.Equal("ifoakfbpdcdoeenechcleahebpibofpc", darkReader!.EdgeExtensionId);
        Assert.Equal("addon@darkreader.org", darkReader.FirefoxExtensionId);
        Assert.Contains("addons.mozilla.org/firefox/downloads/latest/darkreader/latest.xpi", darkReader.FirefoxInstallUrl);

        var ubol = ExtensionsCatalog.Find(ExtensionsCatalog.IdUBlockOriginLite);
        Assert.NotNull(ubol);
        Assert.Equal("cimighlppcgcoapaliogpjjdehbnofhn", ubol!.EdgeExtensionId);
        Assert.Equal("uBOLiteRedux@raymondhill.net", ubol.FirefoxExtensionId);
        Assert.Contains("addons.mozilla.org/firefox/downloads/latest/ublock-origin-lite/latest.xpi", ubol.FirefoxInstallUrl);
    }

    [Fact]
    public void BundledPngIcons_ExistInUiAssets_ForVisualCards()
    {
        var dir = new System.IO.DirectoryInfo(AppContext.BaseDirectory);
        string? repoRoot = null;
        while (dir != null)
        {
            if (System.IO.File.Exists(System.IO.Path.Combine(dir.FullName, "LockSuite.sln")))
            {
                repoRoot = dir.FullName;
                break;
            }
            dir = dir.Parent;
        }
        if (repoRoot == null) return;

        string iconsDir = System.IO.Path.Combine(repoRoot, "src", "LockSuite.UI", "Assets", "Extensions");
        string[] expectedPngs =
        {
            "bypass-google-redirect.png",
            "google-docs-offline.png",
            "google-translate.png",
            "google-chat-video-fixer.png",
            "google-chat-audio-speed.png",
            "prog-player.png",
            "dark-reader.png",
            "ublock-origin-lite.png",
            "gofullpage.png",
            "tampermonkey.png"
        };
        foreach (var file in expectedPngs)
        {
            string full = System.IO.Path.Combine(iconsDir, file);
            Assert.True(System.IO.File.Exists(full), $"Falta el icono {full}");
            Assert.True(new System.IO.FileInfo(full).Length > 0, $"Icono vacío {full}");
        }
    }

    [Fact]
    public void Tampermonkey_IncludesUserScriptsInstructionsAndCrossBrowserMetadata()
    {
        var tm = ExtensionsCatalog.Find(ExtensionsCatalog.IdTampermonkey);
        Assert.NotNull(tm);
        Assert.Equal("iikmkjmpaadaobahmlepeloendndfphd", tm!.EdgeExtensionId);
        Assert.Equal("firefox@tampermonkey.net", tm.FirefoxExtensionId);
        Assert.Contains("addons.mozilla.org/firefox/downloads/latest/tampermonkey/latest.xpi", tm.FirefoxInstallUrl);
        Assert.NotNull(tm.SetupInstructions);
        Assert.Contains("secuencias de comandos de usuario", tm.SetupInstructions, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("chrome://extensions/?id=dhdgffkkebhmkfjojejmpbldmpobfkfo", tm.ChromeDetailsUrl);
    }

    [Fact]
    public void BrowserUpdateDomains_AllowExtensionDownloadsWithoutOpeningWebStore()
    {
        var cfg = Presets.DefaultConfig();
        Assert.True(cfg.IsAllowed("clients2.google.com"));
        Assert.True(cfg.IsAllowed("clients2.googleusercontent.com"));
        Assert.True(cfg.IsAllowed("edge.microsoft.com"));
        Assert.True(cfg.IsAllowed("msedgeextensions.f.tlu.dl.delivery.mp.microsoft.com"));
        Assert.True(cfg.IsAllowed("addons.mozilla.org"));
        Assert.True(cfg.IsAllowed("addons.cdn.mozilla.net"));

        Assert.False(cfg.IsAllowed("chromewebstore.google.com"));
        Assert.False(cfg.IsAllowed("microsoftedge.microsoft.com"));
        Assert.False(cfg.IsAllowed("www.google.com"));
    }

    [Fact]
    public void PresetSync_InitializesDefaultExtensionOnce_AndPreservesExplicitEmptyList()
    {
        var legacy = WhitelistConfig.FromJson("""
        {
          "version": 2,
          "failClosed": true,
          "learningMode": true,
          "packs": []
        }
        """);
        Assert.Null(legacy.EnabledExtensions);
        Assert.True(PresetSync.Apply(legacy));
        Assert.Equal(new[] { ExtensionsCatalog.IdBypassGoogleRedirect }, legacy.EnabledExtensions);

        // Quitar todas explícitamente (lista vacía no nula) debe respetarse.
        legacy.EnabledExtensions = new List<string>();
        Assert.False(PresetSync.Apply(legacy));
        Assert.Empty(legacy.EnabledExtensions);

        // Desconocidos o duplicados se depuran en orden del catálogo.
        legacy.EnabledExtensions = new List<string>
        {
            ExtensionsCatalog.IdTampermonkey,
            "unknown-id",
            ExtensionsCatalog.IdBypassGoogleRedirect,
            ExtensionsCatalog.IdTampermonkey
        };
        Assert.True(PresetSync.Apply(legacy));
        Assert.Equal(
            new[] { ExtensionsCatalog.IdBypassGoogleRedirect, ExtensionsCatalog.IdTampermonkey },
            legacy.EnabledExtensions);
        Assert.False(PresetSync.Apply(legacy));
    }

    [Fact]
    public void DomainBackupText_RoundTrip_PreservesEnabledExtensionsIncludingEmpty()
    {
        var cfg = Presets.DefaultConfig();
        cfg.EnabledExtensions = new List<string>
        {
            ExtensionsCatalog.IdGoogleChatVideoFixer,
            ExtensionsCatalog.IdTampermonkey
        };

        string exported = DomainBackupText.Export(cfg);
        var imported = DomainBackupText.Import(exported);

        Assert.True(imported.Success, imported.ErrorMessage);
        Assert.NotNull(imported.Config);
        Assert.Equal(
            new[] { ExtensionsCatalog.IdGoogleChatVideoFixer, ExtensionsCatalog.IdTampermonkey },
            imported.Config!.EnabledExtensions);

        cfg.EnabledExtensions = new List<string>();
        string emptyExported = DomainBackupText.Export(cfg);
        var emptyImported = DomainBackupText.Import(emptyExported);
        Assert.True(emptyImported.Success, emptyImported.ErrorMessage);
        Assert.Empty(emptyImported.Config!.EnabledExtensions!);
    }
}
