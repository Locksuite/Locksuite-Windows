using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using LockSuite.Core;
using LockSuite.Service.Config;
using LockSuite.Service.Dns;
using LockSuite.Service.Feedback;
using LockSuite.Service.Ipc;
using LockSuite.Service.Learning;
using LockSuite.Service.Proxy;
using LockSuite.Service.Security;
using LockSuite.Service.Trial;
using LockSuite.Service.Updates;
using LockSuite.Service.Wfp;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service;

public static class Program
{
    public const string ServiceName = "LockSuiteService";
    public const string DisplayName = "LockSuite Filtering Service";
    public const string Version = "0.6.7";

    public static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            string cmd = args[0].ToLowerInvariant();
            switch (cmd)
            {
                case "--install":
                    return InstallService();
                case "--uninstall":
                    return UninstallService();
                case "--start":
                    return StartServiceCommand();
                case "--stop":
                    return StopServiceCommand();
                case "--set-password-file":
                    return SetPasswordFromFile(args);
                case "--set-trial":
                    return SetTrial(args);
                case "--trial-status":
                    return TrialStatus();
                case "--reset-wfp":
                    return ResetWfp();
                case "--run":
                case "--console":
                case "--test-wfp":
                    return RunConsole(args);
                case "--help":
                case "-h":
                    PrintHelp();
                    return 0;
            }
        }

        // Ejecución como servicio de Windows (o fallback a consola)
        try
        {
            CreateHostBuilder(args, testWfpMode: false).Build().Run();
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error fatal en el servicio: {ex.Message}");
            return 1;
        }
    }

    private static int RunConsole(string[] args)
    {
        Console.WriteLine("==================================================");
        Console.WriteLine($"  LockSuite Service {Version} — Modo Consola      ");
        Console.WriteLine("==================================================");

        bool testWfp = args.Contains("--test-wfp", StringComparer.OrdinalIgnoreCase);
        if (testWfp)
        {
            Console.WriteLine("AVISO: Modo --test-wfp activo con auto-rollback en 30s.");
        }

        try
        {
            CreateHostBuilder(args, testWfpMode: testWfp).Build().Run();
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error en ejecución de consola: {ex.Message}");
            return 1;
        }
    }

    public static IHostBuilder CreateHostBuilder(string[] args, bool testWfpMode = false) =>
        Host.CreateDefaultBuilder(args)
            .UseWindowsService(options =>
            {
                options.ServiceName = ServiceName;
            })
            .ConfigureLogging((context, logging) =>
            {
                logging.ClearProviders();
                logging.AddConsole();
                if (OperatingSystem.IsWindows())
                {
                    logging.AddEventLog(settings =>
                    {
                        settings.SourceName = ServiceName;
                    });
                }
            })
            .ConfigureServices((hostContext, services) =>
            {
                services.AddSingleton<ConfigManager>();
                services.AddSingleton<SecurityManager>();
                services.AddSingleton<IWfpManager, WfpManager>();
                services.AddSingleton<LearningManager>();
                services.AddSingleton<DnsResolver>();
                services.AddSingleton<DnsConfigurator>();
                services.AddSingleton<SniProxy>(sp => new SniProxy(
                    sp.GetRequiredService<ILogger<SniProxy>>(),
                    sp.GetRequiredService<ConfigManager>(),
                    sp.GetRequiredService<LearningManager>(),
                    sp.GetRequiredService<DnsResolver>()));
                services.AddSingleton<LockSuite.Service.CaptivePortal.CaptivePortalManager>(sp =>
                    new LockSuite.Service.CaptivePortal.CaptivePortalManager(
                        sp.GetRequiredService<ILogger<LockSuite.Service.CaptivePortal.CaptivePortalManager>>(),
                        sp.GetRequiredService<IWfpManager>(),
                        sp.GetRequiredService<DnsConfigurator>(),
                        () => sp.GetRequiredService<DnsResolver>().IsListening,
                        isHostAllowed: host => sp.GetRequiredService<ConfigManager>().IsAllowed(host),
                        isHostHardBlocked: host => sp.GetRequiredService<ConfigManager>().IsHardBlocked(host)));
                services.AddSingleton<FeedbackManager>(sp => new FeedbackManager(
                    sp.GetRequiredService<ILogger<FeedbackManager>>(),
                    sp.GetRequiredService<ConfigManager>(),
                    sp.GetRequiredService<IWfpManager>(),
                    sp.GetRequiredService<DnsResolver>(),
                    sp.GetRequiredService<LearningManager>(),
                    sp.GetRequiredService<DnsConfigurator>(),
                    sp.GetRequiredService<SniProxy>(),
                    sp.GetRequiredService<LockSuite.Service.CaptivePortal.CaptivePortalManager>()));
                services.AddSingleton<NamedPipeServer>(sp => new NamedPipeServer(
                    sp.GetRequiredService<ILogger<NamedPipeServer>>(),
                    sp.GetRequiredService<ConfigManager>(),
                    sp.GetRequiredService<SecurityManager>(),
                    sp.GetRequiredService<IWfpManager>(),
                    sp.GetRequiredService<DnsResolver>(),
                    sp.GetRequiredService<LearningManager>(),
                    sp.GetRequiredService<TrialManager>(),
                    null,
                    sp.GetRequiredService<LockSuite.Service.CaptivePortal.CaptivePortalManager>(),
                    sp.GetRequiredService<SniProxy>(),
                    sp.GetRequiredService<DnsConfigurator>(),
                    sp.GetRequiredService<FeedbackManager>()));
                services.AddSingleton<UpdateManager>(sp => new UpdateManager(
                    sp.GetRequiredService<ILogger<UpdateManager>>(),
                    null,
                    sp.GetRequiredService<DnsResolver>()));
                services.AddSingleton<TrialManager>();

                services.AddHostedService(sp => new Worker(
                    sp.GetRequiredService<ILogger<Worker>>(),
                    sp.GetRequiredService<ConfigManager>(),
                    sp.GetRequiredService<IWfpManager>(),
                    sp.GetRequiredService<DnsResolver>(),
                    sp.GetRequiredService<DnsConfigurator>(),
                    sp.GetRequiredService<NamedPipeServer>(),
                    sp.GetRequiredService<UpdateManager>(),
                    sp.GetRequiredService<TrialManager>(),
                    sp.GetRequiredService<SniProxy>(),
                    sp.GetRequiredService<LockSuite.Service.CaptivePortal.CaptivePortalManager>(),
                    testWfpMode: testWfpMode
                ));
            });

    private static ILoggerFactory CreateCliLoggerFactory() =>
        LoggerFactory.Create(b =>
        {
            b.AddConsole();
            b.SetMinimumLevel(LogLevel.Information);
        });

    /// <summary>
    /// Fija la contraseña maestra inicial leyéndola de un archivo (lo usa el instalador para
    /// que el tutor la defina durante la instalación, ANTES de que el usuario estándar pueda
    /// abrir la app y fijarla él mismo). El archivo se sobrescribe y borra tras leerlo.
    /// </summary>
    private static int SetPasswordFromFile(string[] args)
    {
        if (args.Length < 2 || string.IsNullOrWhiteSpace(args[1]))
        {
            Console.Error.WriteLine("Uso: --set-password-file <ruta-del-archivo>");
            return 2;
        }

        string path = args[1];
        string password = string.Empty;
        try
        {
            password = File.ReadAllText(path).TrimEnd('\r', '\n');
        }
        catch (Exception ex)
        {
            string msg = $"No se pudo leer el archivo de contraseña: {ex.Message}";
            AppendCliLog(msg);
            Console.Error.WriteLine(msg);
            return 1;
        }
        finally
        {
            TryWipeAndDelete(path);
        }

        if (string.IsNullOrWhiteSpace(password))
        {
            AppendCliLog("El archivo de contraseña está vacío.");
            Console.Error.WriteLine("El archivo de contraseña está vacío.");
            return 1;
        }

        using var lf = CreateCliLoggerFactory();
        var security = new SecurityManager(lf.CreateLogger<SecurityManager>());

        if (security.IsPasswordSet())
        {
            AppendCliLog("SetPasswordFromFile: la contraseña maestra ya estaba configurada; no se sobrescribe.");
            Console.WriteLine("La contraseña maestra ya estaba configurada; no se sobrescribe.");
            return 0;
        }

        bool ok = security.SetInitialPassword(password);
        string resMsg = ok ? "Contraseña maestra configurada." : "No se pudo configurar la contraseña maestra.";
        AppendCliLog($"SetPasswordFromFile: {resMsg} (ok={ok})");
        Console.WriteLine(resMsg);
        return ok ? 0 : 1;
    }

    /// <summary>
    /// Configura el modo de prueba. Lo usa el instalador (y puede usarse a mano para una
    /// prueba descartable). Uso:
    ///   --set-trial &lt;minutos&gt; [prompt|autoremove] [tutorlock]
    /// Ejemplos:
    ///   --set-trial 1440 prompt           (24 h; al terminar pregunta conservar/quitar)
    ///   --set-trial 10 autoremove         (10 min; al terminar se quita solo — prueba en VM)
    ///   --set-trial 4320 prompt tutorlock (72 h; al terminar pregunta, y quitar pide contraseña del tutor)
    /// </summary>
    private static int SetTrial(string[] args)
    {
        if (args.Length < 2 || !int.TryParse(args[1], out int minutes) || minutes < 1)
        {
            Console.Error.WriteLine("Uso: --set-trial <minutos> [prompt|autoremove] [tutorlock]");
            return 2;
        }

        var action = TrialEndAction.Prompt;
        bool tutorLock = false;
        for (int i = 2; i < args.Length; i++)
        {
            string a = args[i].ToLowerInvariant();
            if (a == "autoremove") action = TrialEndAction.AutoRemove;
            else if (a == "prompt") action = TrialEndAction.Prompt;
            else if (a == "tutorlock") tutorLock = true;
        }

        using var lf = CreateCliLoggerFactory();
        var tm = new TrialManager(lf.CreateLogger<TrialManager>());
        tm.StartTrial(minutes, action, tutorLock);
        string msg = $"Modo de prueba configurado: {minutes} min, al terminar={action}, tutorLock={tutorLock}.";
        AppendCliLog($"SetTrial: {msg}");
        Console.WriteLine(msg);
        return 0;
    }

    private static int TrialStatus()
    {
        using var lf = CreateCliLoggerFactory();
        var tm = new TrialManager(lf.CreateLogger<TrialManager>());
        var s = tm.GetStatus();
        Console.WriteLine($"Enabled={s.Enabled} State={s.State} RemainingSeconds={s.RemainingSeconds} EndUtc={s.EndUtc:o} EndAction={s.EndAction} RequireTutorToRemove={s.RequireTutorToRemove}");
        return 0;
    }

    private static void TryWipeAndDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var len = new FileInfo(path).Length;
                if (len > 0) File.WriteAllBytes(path, new byte[len]);
                File.Delete(path);
            }
        }
        catch { /* best-effort */ }
    }

    /// <summary>
    /// Limpieza total de los artefactos de red de LockSuite (filtros WFP base + subcapa + NRPT).
    /// Pensado para el desinstalador y para recuperación manual del administrador.
    /// </summary>
    private static int ResetWfp()
    {
        using var lf = CreateCliLoggerFactory();
        try
        {
            var wfp = new WfpManager(lf.CreateLogger<WfpManager>());
            wfp.HardReset();

            var dns = new DnsConfigurator(lf.CreateLogger<DnsConfigurator>());
            dns.RemoveNrptRedirect();

            AppendCliLog("Reset de WFP y NRPT completado.");
            Console.WriteLine("Reset de WFP y NRPT completado.");
            return 0;
        }
        catch (Exception ex)
        {
            AppendCliLog($"Error en --reset-wfp: {ex.Message}");
            Console.Error.WriteLine($"Error en --reset-wfp: {ex.Message}");
            return 1;
        }
    }

    private static int InstallService()
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath))
        {
            AppendCliLog("InstallService: no se pudo determinar Environment.ProcessPath.");
            Console.Error.WriteLine("No se pudo determinar la ruta del ejecutable.");
            return 1;
        }

        return InstallServiceCore(exePath, RunScDetailed, AppendCliLog);
    }

    internal static int InstallServiceCore(
        string exePath,
        Func<string, (int ExitCode, string StdOut, string StdErr)> runSc,
        Action<string>? log = null)
    {
        void LogLine(string msg)
        {
            log?.Invoke(msg);
            Console.WriteLine(msg);
        }

        void LogErr(string msg)
        {
            log?.Invoke("ERROR: " + msg);
            Console.Error.WriteLine(msg);
        }

        LogLine($"Instalando servicio '{ServiceName}' (binario: {exePath})...");
        string scArgs = $"create {ServiceName} binPath= \"\\\"{exePath}\\\"\" start= auto depend= BFE DisplayName= \"{DisplayName}\"";
        var createRes = runSc(scArgs);
        if (createRes.ExitCode != 0)
        {
            // 1073 = ERROR_SERVICE_EXISTS. También puede ocurrir si ya existía con otro estado; verificamos query.
            bool exists = createRes.ExitCode == 1073 || runSc($"query {ServiceName}").ExitCode == 0;
            if (!exists)
            {
                LogErr($"sc.exe create falló con código {createRes.ExitCode} y el servicio no existe. Detalle: {createRes.StdOut} {createRes.StdErr}".Trim());
                return createRes.ExitCode != 0 ? createRes.ExitCode : 1;
            }

            LogLine($"El servicio ya existe (create={createRes.ExitCode}); actualizando configuración (upgrade)...");
            var cfgRes = runSc($"config {ServiceName} binPath= \"\\\"{exePath}\\\"\" start= auto depend= BFE DisplayName= \"{DisplayName}\"");
            if (cfgRes.ExitCode != 0)
            {
                LogErr($"sc.exe config falló con código {cfgRes.ExitCode}. Detalle: {cfgRes.StdOut} {cfgRes.StdErr}".Trim());
                return cfgRes.ExitCode;
            }
        }

        // Descripción visible en services.msc (no crítica).
        var descRes = runSc($"description {ServiceName} \"Filtro de internet por lista blanca (LockSuite). Bloquea todo el trafico saliente salvo los dominios permitidos por el tutor.\"");
        if (descRes.ExitCode != 0)
            log?.Invoke($"ADVERTENCIA: sc.exe description devolvió {descRes.ExitCode}");

        // Auto-recuperación: reiniciar el servicio ante caídas (resiliencia / anti-evasión).
        var failRes = runSc($"failure {ServiceName} reset= 86400 actions= restart/5000/restart/5000/restart/5000");
        if (failRes.ExitCode != 0)
            log?.Invoke($"ADVERTENCIA: sc.exe failure devolvió {failRes.ExitCode}");

        var flagRes = runSc($"failureflag {ServiceName} 1");
        if (flagRes.ExitCode != 0)
            log?.Invoke($"ADVERTENCIA: sc.exe failureflag devolvió {flagRes.ExitCode}");

        // Verificación final obligatoria en SCM.
        var verifyRes = runSc($"query {ServiceName}");
        if (verifyRes.ExitCode != 0)
        {
            LogErr($"Verificación post-instalación fallida: sc.exe query devolvió {verifyRes.ExitCode}.");
            return verifyRes.ExitCode != 0 ? verifyRes.ExitCode : 1;
        }

        LogLine($"Servicio '{ServiceName}' instalado y verificado en SCM.");
        return 0;
    }

    private static int UninstallService()
    {
        AppendCliLog($"Desinstalando servicio '{ServiceName}'...");
        Console.WriteLine($"Desinstalando servicio '{ServiceName}'...");
        RunSc($"stop {ServiceName}");
        WaitForServiceStopped(TimeSpan.FromSeconds(15));
        int rc = RunSc($"delete {ServiceName}");
        AppendCliLog($"sc delete {ServiceName} -> {rc}");
        // Limpieza de artefactos de red por si la parada no alcanzó a revertirlos.
        ResetWfp();
        return rc;
    }

    private static int StartServiceCommand()
    {
        return StartServiceCore(RunScDetailed, System.Threading.Thread.Sleep, AppendCliLog);
    }

    internal static int StartServiceCore(
        Func<string, (int ExitCode, string StdOut, string StdErr)> runSc,
        Action<int> sleepMs,
        Action<string>? log = null)
    {
        log?.Invoke($"Iniciando servicio '{ServiceName}'...");
        Console.WriteLine($"Iniciando servicio '{ServiceName}'...");
        var startRes = runSc($"start {ServiceName}");
        // 1056 = ERROR_SERVICE_ALREADY_RUNNING
        if (startRes.ExitCode != 0 && startRes.ExitCode != 1056)
        {
            string msg = $"sc.exe start falló con código {startRes.ExitCode}. {startRes.StdOut} {startRes.StdErr}".Trim();
            log?.Invoke("ERROR: " + msg);
            Console.Error.WriteLine(msg);
            return startRes.ExitCode;
        }

        // Esperar brevemente a que salga de START_PENDING para detectar caídas inmediatas al arrancar.
        for (int i = 0; i < 20; i++)
        {
            var q = runSc($"query {ServiceName}");
            if (q.ExitCode != 0)
            {
                log?.Invoke($"ERROR: sc.exe query tras start devolvió {q.ExitCode}");
                return q.ExitCode;
            }
            if (q.StdOut.Contains("RUNNING", StringComparison.OrdinalIgnoreCase))
            {
                log?.Invoke($"Servicio '{ServiceName}' confirmado en estado RUNNING.");
                return 0;
            }
            if (q.StdOut.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
            {
                log?.Invoke($"ERROR: el servicio '{ServiceName}' se detuvo inmediatamente tras intentar iniciarse.\n{q.StdOut}");
                Console.Error.WriteLine($"El servicio '{ServiceName}' se detuvo inmediatamente tras iniciar.");
                return 1;
            }
            sleepMs(500);
        }

        log?.Invoke($"ADVERTENCIA: '{ServiceName}' sigue en START_PENDING tras 10 s.");
        return 0;
    }

    private static int StopServiceCommand()
    {
        AppendCliLog($"Deteniendo servicio '{ServiceName}'...");
        Console.WriteLine($"Deteniendo servicio '{ServiceName}'...");
        int rc = RunSc($"stop {ServiceName}");
        WaitForServiceStopped(TimeSpan.FromSeconds(15));
        AppendCliLog($"StopServiceCommand finalizó (rc={rc}).");
        return rc;
    }

    private static void WaitForServiceStopped(TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (IsServiceStoppedOrMissing()) return;
            System.Threading.Thread.Sleep(400);
        }
    }

    private static bool IsServiceStoppedOrMissing()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = ResolveScPath(),
                Arguments = $"query {ServiceName}",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return true;
            var outTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(3000)) { try { proc.Kill(true); } catch { } return false; }
            string output = outTask.GetAwaiter().GetResult();
            _ = errTask.GetAwaiter().GetResult();
            if (proc.ExitCode == 1060) return true; // El servicio especificado no existe
            return output.Contains("STOPPED", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static int RunSc(string arguments) => RunScDetailed(arguments).ExitCode;

    private static (int ExitCode, string StdOut, string StdErr) RunScDetailed(string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = ResolveScPath(),
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return (1, string.Empty, "Process.Start devolvió null para sc.exe");
            var outTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(15000))
            {
                try { proc.Kill(true); } catch { }
                string tmsg = $"Timeout al invocar sc.exe {arguments}";
                AppendCliLog("ERROR: " + tmsg);
                Console.Error.WriteLine(tmsg);
                return (1, string.Empty, tmsg);
            }
            string stdout = outTask.GetAwaiter().GetResult();
            string err = errTask.GetAwaiter().GetResult();
            if (!string.IsNullOrEmpty(stdout)) Console.WriteLine(stdout);
            if (!string.IsNullOrEmpty(err)) Console.Error.WriteLine(err);
            return (proc.ExitCode, stdout, err);
        }
        catch (Exception ex)
        {
            string emsg = $"Error al invocar sc.exe ({arguments}): {ex.Message}";
            AppendCliLog("ERROR: " + emsg);
            Console.Error.WriteLine(emsg);
            return (1, string.Empty, ex.Message);
        }
    }

    private static string ResolveScPath()
    {
        try
        {
            string sysDir = Environment.SystemDirectory;
            if (!string.IsNullOrEmpty(sysDir))
            {
                string full = Path.Combine(sysDir, "sc.exe");
                if (File.Exists(full)) return full;
            }
        }
        catch { }
        return "sc.exe";
    }

    private static void AppendCliLog(string message)
    {
        try
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(programData)) return;
            string logsDir = Path.Combine(programData, "LockSuite", "logs");
            Directory.CreateDirectory(logsDir);
            string logPath = Path.Combine(logsDir, "cli.log");
            if (File.Exists(logPath) && new FileInfo(logPath).Length > 512 * 1024)
            {
                string backupPath = logPath + ".bak";
                File.Move(logPath, backupPath, overwrite: true);
            }
            string line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz} [v{Version}] {message}{Environment.NewLine}";
            File.AppendAllText(logPath, line);
        }
        catch
        {
            // Best-effort: nunca falla un comando CLI si no puede escribir logs (p. ej. sin elevación).
        }
    }

    private static void PrintHelp()
    {
        Console.WriteLine($"LockSuite.Service {Version}");
        Console.WriteLine("Uso: LockSuite.Service.exe [opción]");
        Console.WriteLine();
        Console.WriteLine("Opciones:");
        Console.WriteLine("  --run / --console          Ejecuta el servicio en consola interactiva");
        Console.WriteLine("  --test-wfp                 Prueba WFP con auto-rollback automático en 30 segundos");
        Console.WriteLine("  --install                  Instala como Windows Service (requiere Administrador)");
        Console.WriteLine("  --uninstall                Desinstala el Windows Service (requiere Administrador)");
        Console.WriteLine("  --start                    Inicia el Windows Service");
        Console.WriteLine("  --stop                     Detiene el Windows Service");
        Console.WriteLine("  --set-password-file <ruta> Fija la contraseña maestra inicial desde un archivo");
        Console.WriteLine("  --set-trial <min> [prompt|autoremove] [tutorlock]  Configura el modo de prueba");
        Console.WriteLine("  --trial-status             Muestra el estado del modo de prueba");
        Console.WriteLine("  --reset-wfp                Remueve filtros WFP + NRPT de LockSuite (recuperación)");
        Console.WriteLine("  --help                     Muestra esta ayuda");
    }
}
