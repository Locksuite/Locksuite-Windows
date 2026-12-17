using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using LockSuite.Core;
using LockSuite.Service;
using LockSuite.Service.Browsers;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Ipc;
using LockSuite.Service.Learning;
using LockSuite.Service.Security;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class BrowserExtensionPolicyTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _configPath;

    public BrowserExtensionPolicyTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "locksuite_ext_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _configPath = Path.Combine(_tempDir, "whitelist.json");
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    private sealed class InMemoryRegistryPolicyStore : IRegistryPolicyStore
    {
        public readonly Dictionary<(string Key, string Name), string> Strings = new();
        public readonly Dictionary<(string Key, string Name), int> Dwords = new();

        public string? GetStringValue(string subKeyPath, string valueName)
            => Strings.TryGetValue((subKeyPath, valueName), out var v) ? v : null;

        public void SetStringValue(string subKeyPath, string valueName, string value)
            => Strings[(subKeyPath, valueName)] = value;

        public void SetDwordValue(string subKeyPath, string valueName, int value)
            => Dwords[(subKeyPath, valueName)] = value;

        public void DeleteValue(string subKeyPath, string valueName)
        {
            Strings.Remove((subKeyPath, valueName));
            Dwords.Remove((subKeyPath, valueName));
        }
    }

    [Fact]
    public void SyncPolicies_WritesAllApprovedTargets_PreservesSlot9051_AndCleansDisabled()
    {
        var store = new InMemoryRegistryPolicyStore();
        // Simula ranura fija 9051 instalada por LockSuiteSetup.iss ("Don't track me Google").
        store.SetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9051",
            "gdbofhhdmcladcmmfjolgndfkpobecpg;https://clients2.google.com/service/update2/crx");
        store.SetStringValue(BrowserExtensionPolicyManager.FirefoxInstallSubKey, "9051",
            "https://addons.mozilla.org/firefox/downloads/latest/dont-track-me-google1/latest.xpi");

        var mgr = new BrowserExtensionPolicyManager(NullLogger<BrowserExtensionPolicyManager>.Instance, store);

        var res = mgr.SyncPolicies(new[]
        {
            ExtensionsCatalog.IdBypassGoogleRedirect,
            ExtensionsCatalog.IdTampermonkey,
            ExtensionsCatalog.IdDarkReader,
            ExtensionsCatalog.IdUBlockOriginLite
        });

        Assert.True(res.Success);

        // Chrome y Brave: ranuras 9052, 9054, 9060 y 9061 presentes, 9053 eliminada, 9051 intacta
        Assert.Equal("cebdpiiapajkceonikbjoikdchpnbdid;https://clients2.google.com/service/update2/crx",
            store.GetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9052"));
        Assert.Equal("dhdgffkkebhmkfjojejmpbldmpobfkfo;https://clients2.google.com/service/update2/crx",
            store.GetStringValue(BrowserExtensionPolicyManager.BraveForceListSubKey, "9054"));
        Assert.Equal("eimadpbcbfnmbkopoojfekhnkhdbieeh;https://clients2.google.com/service/update2/crx",
            store.GetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9060"));
        Assert.Equal("ddkjiahejlhfcafbddmgiahcphecmpfh;https://clients2.google.com/service/update2/crx",
            store.GetStringValue(BrowserExtensionPolicyManager.BraveForceListSubKey, "9061"));
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9053"));
        Assert.NotNull(store.GetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9051"));

        // Edge: Tampermonkey, Dark Reader y uBlock Origin Lite usan su ID nativo de Edge Add-ons;
        // las Chrome-only (ej. 9052/9053) no ensucian edge://policy con entradas ignoradas.
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.EdgeForceListSubKey, "9052"));
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.EdgeForceListSubKey, "9053"));
        Assert.Equal("iikmkjmpaadaobahmlepeloendndfphd;https://edge.microsoft.com/extensionwebstorebase/v1/crx",
            store.GetStringValue(BrowserExtensionPolicyManager.EdgeForceListSubKey, "9054"));
        Assert.Equal("ifoakfbpdcdoeenechcleahebpibofpc;https://edge.microsoft.com/extensionwebstorebase/v1/crx",
            store.GetStringValue(BrowserExtensionPolicyManager.EdgeForceListSubKey, "9060"));
        Assert.Equal("cimighlppcgcoapaliogpjjdehbnofhn;https://edge.microsoft.com/extensionwebstorebase/v1/crx",
            store.GetStringValue(BrowserExtensionPolicyManager.EdgeForceListSubKey, "9061"));
        Assert.Equal(1, store.Dwords[(BrowserExtensionPolicyManager.EdgePolicySubKey, BrowserExtensionPolicyManager.EdgeAllowOtherStoresValue)]);

        // Firefox: Tampermonkey, Dark Reader, uBlock Lite y Bypass Google Redirect en Install, nunca en Uninstall
        Assert.Contains("bypass-google-redirect-notice", store.GetStringValue(BrowserExtensionPolicyManager.FirefoxInstallSubKey, "9052"));
        Assert.Contains("tampermonkey", store.GetStringValue(BrowserExtensionPolicyManager.FirefoxInstallSubKey, "9054"));
        Assert.Contains("darkreader", store.GetStringValue(BrowserExtensionPolicyManager.FirefoxInstallSubKey, "9060"));
        Assert.Contains("ublock-origin-lite", store.GetStringValue(BrowserExtensionPolicyManager.FirefoxInstallSubKey, "9061"));
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.FirefoxUninstallSubKey, "9054"));

        // Deshabilitar Tampermonkey lo mueve a Firefox\Extensions\Uninstall porque estaba gestionado por LockSuite
        mgr.SyncPolicies(new[] { ExtensionsCatalog.IdBypassGoogleRedirect });
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9054"));
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.EdgeForceListSubKey, "9054"));
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.FirefoxInstallSubKey, "9054"));
        Assert.Equal("firefox@tampermonkey.net", store.GetStringValue(BrowserExtensionPolicyManager.FirefoxUninstallSubKey, "9054"));

        // ClearManagedPolicies elimina ranuras 9052+ sin tocar 9051
        mgr.ClearManagedPolicies();
        Assert.NotNull(store.GetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9051"));
        Assert.NotNull(store.GetStringValue(BrowserExtensionPolicyManager.FirefoxInstallSubKey, "9051"));
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9052"));
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.FirefoxInstallSubKey, "9052"));
        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.FirefoxUninstallSubKey, "9054"));
    }

    [Fact]
    public void SyncPolicies_DoesNotForceFirefoxUninstall_WhenAddonWasNeverPolicyInstalled()
    {
        var store = new InMemoryRegistryPolicyStore();
        var mgr = new BrowserExtensionPolicyManager(NullLogger<BrowserExtensionPolicyManager>.Instance, store);

        mgr.SyncPolicies(Array.Empty<string>());

        Assert.Null(store.GetStringValue(BrowserExtensionPolicyManager.FirefoxUninstallSubKey, "9054"));
    }

    [Fact]
    public void ConfigManager_SetExtensionEnabled_PersistsAcrossReload_AndRejectsUnknown()
    {
        var cm = new ConfigManager(NullLogger<ConfigManager>.Instance, _configPath);
        Assert.Equal(new[] { ExtensionsCatalog.IdBypassGoogleRedirect }, cm.GetEnabledExtensions());

        Assert.False(cm.SetExtensionEnabled("evil-unknown-id", true, out var err));
        Assert.NotNull(err);

        Assert.True(cm.SetExtensionEnabled(ExtensionsCatalog.IdGoogleChatVideoFixer, true, out _));
        Assert.True(cm.SetExtensionEnabled(ExtensionsCatalog.IdBypassGoogleRedirect, false, out _));

        var reloaded = new ConfigManager(NullLogger<ConfigManager>.Instance, _configPath);
        Assert.Equal(new[] { ExtensionsCatalog.IdGoogleChatVideoFixer }, reloaded.GetEnabledExtensions());
        Assert.Equal(new[] { ExtensionsCatalog.IdGoogleChatVideoFixer }, reloaded.GetDiagnosticsSnapshot().EnabledExtensions);
    }

    [Fact]
    public void NamedPipeServer_SetBrowserExtension_WorksWithoutTutorPassword_AndRejectsUnknown()
    {
        var cm = new ConfigManager(NullLogger<ConfigManager>.Instance, _configPath);
        var sec = new SecurityManager(NullLogger<SecurityManager>.Instance, Path.Combine(_tempDir, "auth.dat"));
        Assert.True(sec.SetInitialPassword("TutorPass123!"));

        using var wfp = new WfpManager(NullLogger<WfpManager>.Instance, forceSimulation: true);
        wfp.Initialize(failClosed: false);
        var learning = new LearningManager(NullLogger<LearningManager>.Instance, Path.Combine(_tempDir, "blocked.json"));
        using var dns = new DnsResolver(NullLogger<DnsResolver>.Instance, cm, wfp, learning, listenPort: 5362);

        var store = new InMemoryRegistryPolicyStore();
        var extMgr = new BrowserExtensionPolicyManager(NullLogger<BrowserExtensionPolicyManager>.Instance, store);

        using var server = new NamedPipeServer(
            NullLogger<NamedPipeServer>.Instance, cm, sec, wfp, dns, learning,
            extensionPolicyManager: extMgr);

        // Usuario estándar sin SessionToken puede habilitar una extensión del catálogo curado
        var okResp = server.ProcessRequest(new IpcRequest
        {
            Command = "SetBrowserExtension",
            SessionToken = null,
            Payload = JsonSerializer.Serialize(new SetBrowserExtensionDto
            {
                Id = ExtensionsCatalog.IdGoogleChatAudioDownloader,
                Enabled = true
            })
        });

        Assert.True(okResp.Success, okResp.ErrorMessage);
        var dto = JsonSerializer.Deserialize<SetBrowserExtensionResultDto>(okResp.Payload!);
        Assert.NotNull(dto);
        Assert.True(dto!.Enabled);
        Assert.Contains(ExtensionsCatalog.IdGoogleChatAudioDownloader, dto.EnabledExtensions);
        Assert.Equal("neopkjnhhhekdnncampfkeckjjljechi;https://clients2.google.com/service/update2/crx",
            store.GetStringValue(BrowserExtensionPolicyManager.ChromeForceListSubKey, "9056"));

        // Extensión arbitraria fuera del catálogo es rechazada
        var badResp = server.ProcessRequest(new IpcRequest
        {
            Command = "SetBrowserExtension",
            SessionToken = null,
            Payload = JsonSerializer.Serialize(new SetBrowserExtensionDto
            {
                Id = "arbitrary-third-party-extension",
                Enabled = true
            })
        });
        Assert.False(badResp.Success);
    }

    [Fact]
    public void UninstallServiceCore_InvokesClearBrowserExtensionsCallback()
    {
        bool cleared = false;
        int rc = Program.UninstallServiceCore(
            cmd => cmd.StartsWith("failure ", StringComparison.OrdinalIgnoreCase)
                ? (1060, "", "")
                : (0, "", ""),
            _ => { },
            resetWfp: () => 0,
            clearBrowserExtensions: () => cleared = true);

        Assert.Equal(0, rc);
        Assert.True(cleared);
    }
}
