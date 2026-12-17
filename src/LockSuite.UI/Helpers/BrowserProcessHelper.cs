using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;

namespace LockSuite.UI.Helpers;

public sealed record RunningBrowserInfo(
    string Key,
    string DisplayName,
    string ProcessName,
    string? PolicySchemeUrl,
    bool HasVisibleWindow,
    string? ExePath);

public sealed record BrowserRestartResult(
    int ClosedBrowsersCount,
    IReadOnlyList<string> RelaunchedNames);

/// <summary>
/// Detecta navegadores en ejecución (incluidos procesos ocultos en segundo plano como
/// "Seguir ejecutando apps en segundo plano" de Chrome o "Startup boost" de Edge),
/// que impiden que se recarguen políticas nuevas de HKLM\SOFTWARE\Policies al cerrar ventanas.
/// </summary>
public static class BrowserProcessHelper
{
    private sealed record BrowserSpec(
        string Key,
        string DisplayName,
        string ProcessName,
        string? PolicyUrl,
        string[] FallbackExePaths);

    private static readonly BrowserSpec[] Specs =
    {
        new("chrome", "Google Chrome", "chrome", "chrome://policy", new[]
        {
            @"Google\Chrome\Application\chrome.exe"
        }),
        new("brave", "Brave", "brave", "brave://policy", new[]
        {
            @"BraveSoftware\Brave-Browser\Application\brave.exe"
        }),
        new("edge", "Microsoft Edge", "msedge", "edge://policy", new[]
        {
            @"Microsoft\Edge\Application\msedge.exe"
        }),
        new("firefox", "Firefox", "firefox", null, new[]
        {
            @"Mozilla Firefox\firefox.exe"
        })
    };

    public static IReadOnlyList<RunningBrowserInfo> GetRunningBrowsers()
    {
        var result = new List<RunningBrowserInfo>();
        foreach (var spec in Specs)
        {
            Process[] procs;
            try
            {
                procs = Process.GetProcessesByName(spec.ProcessName);
            }
            catch
            {
                continue;
            }

            if (procs.Length == 0) continue;

            bool hasVisibleWindow = false;
            string? exePath = null;
            try
            {
                foreach (var p in procs)
                {
                    try
                    {
                        if (p.MainWindowHandle != IntPtr.Zero)
                        {
                            hasVisibleWindow = true;
                        }
                        if (exePath == null)
                        {
                            exePath = TryGetProcessPath(p);
                        }
                    }
                    catch
                    {
                        // best-effort
                    }
                }
            }
            finally
            {
                foreach (var p in procs)
                {
                    try { p.Dispose(); } catch { }
                }
            }

            exePath ??= ResolveFallbackExePath(spec.FallbackExePaths);
            result.Add(new RunningBrowserInfo(
                spec.Key,
                spec.DisplayName,
                spec.ProcessName,
                spec.PolicyUrl,
                hasVisibleWindow,
                exePath));
        }
        return result;
    }

    public static BrowserRestartResult RestartBrowsers(IReadOnlyList<RunningBrowserInfo> browsers)
    {
        var relaunched = new List<string>();
        int closedCount = 0;

        foreach (var b in browsers)
        {
            if (TerminateBrowserProcesses(b.ProcessName))
            {
                closedCount++;
            }
        }

        // Breve pausa para que el SO termine de liberar perfiles / lockfiles del navegador.
        if (closedCount > 0)
        {
            Thread.Sleep(350);
        }

        foreach (var b in browsers.Where(x => x.HasVisibleWindow))
        {
            if (LaunchBrowser(b))
            {
                relaunched.Add(b.DisplayName);
            }
        }

        return new BrowserRestartResult(closedCount, relaunched);
    }

    public static bool TryOpenPolicyPage(out string? openedBrowserName)
    {
        openedBrowserName = null;
        var running = GetRunningBrowsers();
        var target = running.FirstOrDefault(b => b.HasVisibleWindow && !string.IsNullOrWhiteSpace(b.PolicySchemeUrl))
            ?? running.FirstOrDefault(b => !string.IsNullOrWhiteSpace(b.PolicySchemeUrl));

        if (target == null || string.IsNullOrWhiteSpace(target.PolicySchemeUrl))
        {
            return false;
        }

        try
        {
            string fileName = !string.IsNullOrWhiteSpace(target.ExePath) && File.Exists(target.ExePath)
                ? target.ExePath!
                : target.ProcessName + ".exe";

            Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = target.PolicySchemeUrl,
                UseShellExecute = true
            });
            openedBrowserName = target.DisplayName;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TerminateBrowserProcesses(string processName)
    {
        bool hadAny = false;
        Process[] initial;
        try
        {
            initial = Process.GetProcessesByName(processName);
        }
        catch
        {
            return false;
        }

        if (initial.Length == 0) return false;
        hadAny = true;

        try
        {
            foreach (var p in initial)
            {
                try
                {
                    if (p.MainWindowHandle != IntPtr.Zero)
                    {
                        _ = p.CloseMainWindow();
                    }
                }
                catch { }
            }
        }
        finally
        {
            foreach (var p in initial)
            {
                try { p.Dispose(); } catch { }
            }
        }

        // Esperar cierre ordenado breve antes de terminar procesos en segundo plano.
        var deadline = Environment.TickCount64 + 1500;
        while (Environment.TickCount64 < deadline)
        {
            if (!AnyProcessAlive(processName)) return true;
            Thread.Sleep(150);
        }

        Process[] remaining;
        try
        {
            remaining = Process.GetProcessesByName(processName);
        }
        catch
        {
            return hadAny;
        }

        try
        {
            foreach (var p in remaining)
            {
                try
                {
                    p.Kill(entireProcessTree: true);
                    p.WaitForExit(2000);
                }
                catch { }
            }
        }
        finally
        {
            foreach (var p in remaining)
            {
                try { p.Dispose(); } catch { }
            }
        }

        return hadAny;
    }

    private static bool AnyProcessAlive(string processName)
    {
        try
        {
            var procs = Process.GetProcessesByName(processName);
            bool any = procs.Length > 0;
            foreach (var p in procs)
            {
                try { p.Dispose(); } catch { }
            }
            return any;
        }
        catch
        {
            return false;
        }
    }

    private static bool LaunchBrowser(RunningBrowserInfo browser)
    {
        try
        {
            string fileName = !string.IsNullOrWhiteSpace(browser.ExePath) && File.Exists(browser.ExePath)
                ? browser.ExePath!
                : browser.ProcessName + ".exe";

            Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                UseShellExecute = true
            });
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string? TryGetProcessPath(Process p)
    {
        try
        {
            return p.MainModule?.FileName;
        }
        catch
        {
            return null;
        }
    }

    private static string? ResolveFallbackExePath(string[] relativeCandidates)
    {
        string[] roots =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
        };

        foreach (var root in roots)
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            foreach (var rel in relativeCandidates)
            {
                string full = Path.Combine(root, rel);
                if (File.Exists(full)) return full;
            }
        }
        return null;
    }
}
