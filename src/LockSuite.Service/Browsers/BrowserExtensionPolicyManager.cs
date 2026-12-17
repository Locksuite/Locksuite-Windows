using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security;
using LockSuite.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace LockSuite.Service.Browsers;

public interface IRegistryPolicyStore
{
    string? GetStringValue(string subKeyPath, string valueName);
    void SetStringValue(string subKeyPath, string valueName, string value);
    void SetDwordValue(string subKeyPath, string valueName, int value);
    void DeleteValue(string subKeyPath, string valueName);
}

public sealed class WindowsRegistryPolicyStore : IRegistryPolicyStore
{
    public string? GetStringValue(string subKeyPath, string valueName)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var subKey = baseKey.OpenSubKey(subKeyPath, writable: false);
        return subKey?.GetValue(valueName) as string;
    }

    public void SetStringValue(string subKeyPath, string valueName, string value)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var subKey = baseKey.CreateSubKey(subKeyPath, writable: true)
            ?? throw new InvalidOperationException($"No se pudo crear la clave de registro '{subKeyPath}'.");
        subKey.SetValue(valueName, value, RegistryValueKind.String);
    }

    public void SetDwordValue(string subKeyPath, string valueName, int value)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var subKey = baseKey.CreateSubKey(subKeyPath, writable: true)
            ?? throw new InvalidOperationException($"No se pudo crear la clave de registro '{subKeyPath}'.");
        subKey.SetValue(valueName, value, RegistryValueKind.DWord);
    }

    public void DeleteValue(string subKeyPath, string valueName)
    {
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var subKey = baseKey.OpenSubKey(subKeyPath, writable: true);
        if (subKey is null) return;
        subKey.DeleteValue(valueName, throwOnMissingValue: false);
    }
}

public sealed record BrowserExtensionSyncResult(
    bool Success,
    IReadOnlyList<string> EnabledIds,
    string? Warning = null);

/// <summary>
/// Sincroniza en HKLM\SOFTWARE\Policies las políticas de extensiones aprobadas de LockSuite
/// para Chrome, Brave, Edge y Firefox, sin abrir ninguna tienda web en el filtro DNS/WFP.
/// </summary>
public sealed class BrowserExtensionPolicyManager
{
    public const string ChromeForceListSubKey = @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist";
    public const string BraveForceListSubKey = @"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist";
    public const string EdgePolicySubKey = @"SOFTWARE\Policies\Microsoft\Edge";
    public const string EdgeForceListSubKey = @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist";
    public const string EdgeAllowOtherStoresValue = "ControlDefaultStateOfAllowExtensionFromOtherStoresSettingEnabled";
    public const string FirefoxInstallSubKey = @"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install";
    public const string FirefoxUninstallSubKey = @"SOFTWARE\Policies\Mozilla\Firefox\Extensions\Uninstall";

    private readonly ILogger<BrowserExtensionPolicyManager> _logger;
    private readonly IRegistryPolicyStore _store;
    private readonly object _syncLock = new();

    public BrowserExtensionPolicyManager(
        ILogger<BrowserExtensionPolicyManager> logger,
        IRegistryPolicyStore? store = null)
    {
        _logger = logger;
        _store = store ?? new WindowsRegistryPolicyStore();
    }

    public BrowserExtensionSyncResult SyncPolicies(IEnumerable<string>? enabledExtensionIds)
    {
        var normalized = ExtensionsCatalog.NormalizeEnabledIds(enabledExtensionIds);
        var enabledSet = new HashSet<string>(normalized, StringComparer.OrdinalIgnoreCase);

        if (!OperatingSystem.IsWindows() && _store is WindowsRegistryPolicyStore)
        {
            return new BrowserExtensionSyncResult(true, normalized);
        }

        lock (_syncLock)
        {
            try
            {
                if (enabledSet.Count > 0)
                {
                    _store.SetDwordValue(EdgePolicySubKey, EdgeAllowOtherStoresValue, 1);
                }

                foreach (var def in ExtensionsCatalog.Catalog)
                {
                    string slot = def.PolicySlot.ToString(CultureInfo.InvariantCulture);
                    bool enabled = enabledSet.Contains(def.Id);

                    SyncChromiumBrowser(ChromeForceListSubKey, slot, enabled, def.ChromeExtensionId, ExtensionsCatalog.ChromeWebStoreUpdateUrl);
                    SyncChromiumBrowser(BraveForceListSubKey, slot, enabled, def.ChromeExtensionId, ExtensionsCatalog.ChromeWebStoreUpdateUrl);

                    // Para Edge: usar Edge Add-ons nativo cuando existe (funciona tambien sin dominio AD);
                    // sino usar Chrome Web Store ID como respaldo para equipos unidos a dominio / Entra ID.
                    if (!string.IsNullOrWhiteSpace(def.EdgeExtensionId))
                    {
                        SyncChromiumBrowser(EdgeForceListSubKey, slot, enabled, def.EdgeExtensionId, ExtensionsCatalog.EdgeAddonsUpdateUrl);
                    }
                    else
                    {
                        SyncChromiumBrowser(EdgeForceListSubKey, slot, enabled, def.ChromeExtensionId, ExtensionsCatalog.ChromeWebStoreUpdateUrl);
                    }

                    SyncFirefoxExtension(slot, enabled, def);
                }

                _logger.LogInformation("Políticas de extensiones sincronizadas ({Count} activas: {Ids})",
                    normalized.Count,
                    normalized.Count == 0 ? "ninguna" : string.Join(", ", normalized));
                return new BrowserExtensionSyncResult(true, normalized);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
            {
                string msg = $"Sin permisos de administrador para escribir políticas de navegador ({ex.Message}).";
                _logger.LogWarning(ex, "Sin permisos para sincronizar políticas de extensiones.");
                return new BrowserExtensionSyncResult(false, normalized, msg);
            }
            catch (Exception ex)
            {
                string msg = $"Error sincronizando políticas de extensiones: {ex.Message}";
                _logger.LogError(ex, "Error inesperado sincronizando políticas de extensiones.");
                return new BrowserExtensionSyncResult(false, normalized, msg);
            }
        }
    }

    /// <summary>
    /// Limpia todas las ranuras gestionadas por el catálogo de LockSuite (>= 9052) al desinstalar.
    /// No toca la ranura fija 9051 reservada al instalador Inno Setup.
    /// </summary>
    public void ClearManagedPolicies()
    {
        if (!OperatingSystem.IsWindows() && _store is WindowsRegistryPolicyStore) return;

        lock (_syncLock)
        {
            foreach (var def in ExtensionsCatalog.Catalog)
            {
                string slot = def.PolicySlot.ToString(CultureInfo.InvariantCulture);
                TryDelete(ChromeForceListSubKey, slot);
                TryDelete(BraveForceListSubKey, slot);
                TryDelete(EdgeForceListSubKey, slot);
                TryDelete(FirefoxInstallSubKey, slot);
                TryDelete(FirefoxUninstallSubKey, slot);
            }
        }
    }

    private void SyncChromiumBrowser(string forceListSubKey, string slot, bool enabled, string? extensionId, string updateUrl)
    {
        if (enabled && !string.IsNullOrWhiteSpace(extensionId))
        {
            _store.SetStringValue(forceListSubKey, slot, $"{extensionId};{updateUrl}");
        }
        else
        {
            _store.DeleteValue(forceListSubKey, slot);
        }
    }

    private void SyncFirefoxExtension(string slot, bool enabled, BrowserExtensionDefinition def)
    {
        if (enabled && !string.IsNullOrWhiteSpace(def.FirefoxInstallUrl))
        {
            _store.DeleteValue(FirefoxUninstallSubKey, slot);
            _store.SetStringValue(FirefoxInstallSubKey, slot, def.FirefoxInstallUrl);
            return;
        }

        // Solo agrega a Extensions\Uninstall si esa ranura habia sido instalada por politica de LockSuite,
        // evitando desinstalar una extension que el usuario ya tenia instalada manualmente antes.
        bool wasInstalledByPolicy = !string.IsNullOrEmpty(_store.GetStringValue(FirefoxInstallSubKey, slot));
        _store.DeleteValue(FirefoxInstallSubKey, slot);

        if (wasInstalledByPolicy && !string.IsNullOrWhiteSpace(def.FirefoxExtensionId))
        {
            _store.SetStringValue(FirefoxUninstallSubKey, slot, def.FirefoxExtensionId);
        }
    }

    private void TryDelete(string subKeyPath, string valueName)
    {
        try
        {
            _store.DeleteValue(subKeyPath, valueName);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "No se pudo limpiar {SubKey}\\{Value}", subKeyPath, valueName);
        }
    }
}
