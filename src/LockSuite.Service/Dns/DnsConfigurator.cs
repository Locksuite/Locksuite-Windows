using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Dns;

/// <summary>
/// Configura Windows para dirigir las resoluciones DNS hacia el resolutor local (127.0.0.1)
/// y permite restaurar la configuración anterior. Usa reglas NRPT (Name Resolution Policy Table)
/// para el namespace "." (todos los dominios).
/// </summary>
public sealed class DnsConfigurator
{
    private const int PowerShellTimeoutMs = 25_000;
    private const int ShutdownPowerShellTimeoutMs = 12_000;
    private readonly ILogger<DnsConfigurator> _logger;
    private readonly object _nrptLock = new();
    private readonly object _psLock = new();
    private volatile bool _nrptApplied;
    private volatile bool _shuttingDown;
    private volatile bool _captivePortalSuspended;
    private volatile bool _nrptRemovedDuringShutdown;
    private Process? _activePowerShell;

    public bool IsNrptApplied => _nrptApplied;

    public DnsConfigurator(ILogger<DnsConfigurator> logger)
    {
        _logger = logger;
    }

    /// <summary>Suspende o reanuda la aplicación de NRPT durante la ventana de portal cautivo.</summary>
    public void SetCaptivePortalSuspended(bool suspended)
    {
        lock (_nrptLock)
        {
            _captivePortalSuspended = suspended;
        }
    }

    /// <summary>Evita que una aplicación de NRPT pendiente reaparezca durante el apagado y mata PowerShell en curso.</summary>
    public void BeginShutdown()
    {
        _shuttingDown = true;
        lock (_psLock)
        {
            if (_activePowerShell != null)
            {
                try
                {
                    if (!_activePowerShell.HasExited)
                    {
                        _activePowerShell.Kill(entireProcessTree: true);
                    }
                }
                catch
                {
                    // best-effort
                }
            }
        }
    }

    /// <summary>
    /// Aplica (de forma idempotente) la regla NRPT que redirige todas las consultas DNS del
    /// sistema al resolutor local 127.0.0.1. Primero remueve cualquier regla previa de LockSuite
    /// y luego crea la nueva, todo en UNA sola invocación de PowerShell para acelerar el arranque.
    /// </summary>
    public bool ApplyNrptRedirect()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return false;

        lock (_nrptLock)
        {
            if (_shuttingDown || _captivePortalSuspended) return false;

            try
            {
                string psCommand =
                    "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'LockSuiteDNS' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; " +
                    "Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment 'LockSuiteDNS' -ErrorAction Stop";

                int exit = RunPowerShell(psCommand, out string err, abortOnShutdown: true);
                if (_shuttingDown)
                {
                    RemoveNrptCoreNoLock();
                    return false;
                }

                if (_captivePortalSuspended)
                {
                    RemoveNrptCoreNoLock();
                    return false;
                }

                if (exit == 0)
                {
                    _nrptApplied = true;
                    _logger.LogInformation("Regla NRPT aplicada: todo el tráfico DNS del sistema redirigido a 127.0.0.1");
                    return true;
                }

                _logger.LogWarning("Fallo al aplicar regla NRPT (ExitCode: {Code}): {Error}", exit, err);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error al configurar redirección NRPT de DNS");
            }

            return false;
        }
    }

    /// <summary>
    /// Vacía la caché DNS del sistema (ipconfig /flushdns). Se llama cuando el tutor permite un
    /// dominio nuevo: Windows cachea las respuestas NXDOMAIN (negativas) de los dominios bloqueados,
    /// así que sin esto el dominio recién permitido podía seguir sin abrir unos minutos (caso 3.7).
    /// </summary>
    public void FlushDnsCache()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        try
        {
            string ipconfigPath = ResolveSystemExecutable("ipconfig.exe");
            var psi = new ProcessStartInfo
            {
                FileName = ipconfigPath,
                Arguments = "/flushdns",
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            if (p == null) return;
            var outTask = p.StandardOutput.ReadToEndAsync();
            var errTask = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(5000)) { try { p.Kill(true); } catch { } return; }
            Task.WhenAll(outTask, errTask).Wait(1000);
            _logger.LogInformation("Caché DNS del sistema vaciada (flushdns).");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudo vaciar la caché DNS.");
        }
    }

    internal readonly record struct InterfaceDnsCandidate(
        string Name,
        string Description,
        NetworkInterfaceType InterfaceType,
        bool IsUp,
        bool HasGateway,
        IReadOnlyList<IPAddress> DnsAddresses);

    /// <summary>
    /// Captura los servidores DNS actualmente configurados en las interfaces de red activas
    /// (antes de aplicar la regla NRPT), ignorando interfaces virtuales conocidas y priorizando
    /// adaptadores físicos con puerta de enlace.
    /// </summary>
    public IReadOnlyList<IPAddress> CaptureCurrentDnsServers()
    {
        var candidates = new List<InterfaceDnsCandidate>();

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                IPInterfaceProperties props;
                try
                {
                    props = nic.GetIPProperties();
                }
                catch
                {
                    continue;
                }

                bool hasGateway = false;
                try
                {
                    foreach (var gw in props.GatewayAddresses)
                    {
                        if (gw?.Address != null && !IsExcludedDnsAddress(gw.Address))
                        {
                            hasGateway = true;
                            break;
                        }
                    }
                }
                catch
                {
                    // best-effort
                }

                var dnsList = new List<IPAddress>();
                try
                {
                    foreach (var dns in props.DnsAddresses)
                    {
                        if (dns != null) dnsList.Add(dns);
                    }
                }
                catch
                {
                    continue;
                }

                candidates.Add(new InterfaceDnsCandidate(
                    nic.Name ?? string.Empty,
                    nic.Description ?? string.Empty,
                    nic.NetworkInterfaceType,
                    true,
                    hasGateway,
                    dnsList));
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudieron capturar los servidores DNS del adaptador.");
        }

        return SelectDnsServers(candidates);
    }

    internal static IReadOnlyList<IPAddress> SelectDnsServers(IEnumerable<InterfaceDnsCandidate> candidates)
    {
        var physicalWithGateway = new List<IPAddress>();
        var physicalWithoutGateway = new List<IPAddress>();
        var fallbackVirtualWithGateway = new List<IPAddress>();

        var seenTier1 = new HashSet<IPAddress>();
        var seenTier2 = new HashSet<IPAddress>();
        var seenTier3 = new HashSet<IPAddress>();

        foreach (var nic in candidates)
        {
            if (!nic.IsUp || nic.InterfaceType == NetworkInterfaceType.Loopback)
                continue;

            bool isVirtual = IsVirtualInterface(nic.Name, nic.Description, out bool isAlwaysIgnoredVirtual);
            if (isAlwaysIgnoredVirtual)
                continue;

            foreach (var dns in nic.DnsAddresses)
            {
                if (dns == null || IsExcludedDnsAddress(dns)) continue;

                if (!isVirtual && nic.HasGateway)
                {
                    if (seenTier1.Add(dns)) physicalWithGateway.Add(dns);
                }
                else if (!isVirtual)
                {
                    if (seenTier2.Add(dns)) physicalWithoutGateway.Add(dns);
                }
                else if (nic.HasGateway)
                {
                    if (seenTier3.Add(dns)) fallbackVirtualWithGateway.Add(dns);
                }
            }
        }

        if (physicalWithGateway.Count > 0) return physicalWithGateway;
        if (physicalWithoutGateway.Count > 0) return physicalWithoutGateway;
        return fallbackVirtualWithGateway;
    }

    internal static bool IsVirtualInterface(string name, string description, out bool alwaysIgnore)
    {
        alwaysIgnore = false;
        string n = name ?? string.Empty;
        string d = description ?? string.Empty;

        if (n.Contains("vEthernet", StringComparison.OrdinalIgnoreCase) ||
            d.Contains("vEthernet", StringComparison.OrdinalIgnoreCase) ||
            n.Contains("WSL", StringComparison.OrdinalIgnoreCase) ||
            d.Contains("WSL", StringComparison.OrdinalIgnoreCase) ||
            n.Contains("Docker", StringComparison.OrdinalIgnoreCase) ||
            d.Contains("Docker", StringComparison.OrdinalIgnoreCase) ||
            n.Contains("Loopback", StringComparison.OrdinalIgnoreCase) ||
            d.Contains("Loopback", StringComparison.OrdinalIgnoreCase) ||
            d.Contains("Hyper-V Virtual", StringComparison.OrdinalIgnoreCase))
        {
            alwaysIgnore = true;
            return true;
        }

        if (n.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) ||
            d.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool IsExcludedDnsAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.None) ||
            ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.IPv6None))
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6SiteLocal) return true;
            byte[] bytes = ip.GetAddressBytes();
            if (bytes.Length == 16 && bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0xC0)
            {
                return true; // fec0::/10
            }
        }

        return false;
    }

    /// <summary>Remueve la regla NRPT de LockSuite si fue aplicada.</summary>
    public bool RemoveNrptRedirect()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return false;

        lock (_nrptLock)
        {
            if (_shuttingDown && _nrptRemovedDuringShutdown && !_nrptApplied)
            {
                return true;
            }
            return RemoveNrptCoreNoLock();
        }
    }

    private bool RemoveNrptCoreNoLock()
    {
        try
        {
            string psCommand = "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'LockSuiteDNS' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue";
            int timeoutMs = _shuttingDown ? ShutdownPowerShellTimeoutMs : PowerShellTimeoutMs;
            int exit = RunPowerShell(psCommand, out string err, abortOnShutdown: false, timeoutMs: timeoutMs);
            if (exit == 0)
            {
                _nrptApplied = false;
                if (_shuttingDown)
                {
                    _nrptRemovedDuringShutdown = true;
                }
                _logger.LogInformation("Regla NRPT de LockSuite removida");
                return true;
            }

            _logger.LogWarning("Fallo al remover regla NRPT (ExitCode: {Code}): {Error}", exit, err);
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error al remover regla NRPT");
            return false;
        }
    }

    private static string ResolveSystemExecutable(string relativePath)
    {
        try
        {
            string sysDir = Environment.SystemDirectory;
            if (!string.IsNullOrEmpty(sysDir))
            {
                string full = Path.Combine(sysDir, relativePath);
                if (File.Exists(full)) return full;
            }
        }
        catch { }
        return Path.GetFileName(relativePath);
    }

    private int RunPowerShell(string command, out string stderr, bool abortOnShutdown, int timeoutMs = PowerShellTimeoutMs)
    {
        stderr = string.Empty;
        var psi = new ProcessStartInfo
        {
            FileName = ResolveSystemExecutable(Path.Combine("WindowsPowerShell", "v1.0", "powershell.exe")),
            Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{command}\"",
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };

        using var process = Process.Start(psi);
        if (process == null) return -1;

        lock (_psLock)
        {
            if (abortOnShutdown && _shuttingDown)
            {
                try { process.Kill(true); } catch { }
                stderr = "shutdown";
                return -1;
            }
            _activePowerShell = process;
        }

        try
        {
            var outTask = process.StandardOutput.ReadToEndAsync();
            var errTask = process.StandardError.ReadToEndAsync();

            if (!process.WaitForExit(timeoutMs))
            {
                try { process.Kill(true); } catch { /* best-effort */ }
                stderr = "timeout";
                return -1;
            }

            Task.WhenAll(outTask, errTask).Wait(1000);
            stderr = errTask.IsCompletedSuccessfully ? errTask.Result : string.Empty;
            return process.ExitCode;
        }
        finally
        {
            lock (_psLock)
            {
                if (ReferenceEquals(_activePowerShell, process))
                {
                    _activePowerShell = null;
                }
            }
        }
    }
}
