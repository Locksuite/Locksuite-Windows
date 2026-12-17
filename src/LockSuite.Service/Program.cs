using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using LockSuite.Core;
using LockSuite.Service.Browsers;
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
    public const string Version = "0.6.13";

    public static int Main(string[] args)
        => DispatchMain(args);

    internal static int DispatchMain(string[] args, Func<string[], bool, int>? hostRunner = null)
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
                    return RunConsole(args, hostRunner);
                case "--help":
                case "-h":
                    PrintHelp();
                    return 0;
            }

            if (args[0].StartsWith("-", StringComparison.Ordinal) && !IsKnownHostSwitch(args[0]))
            {
                Console.Error.WriteLine($"Opción desconocida: '{args[0]}'. Usá --help para ver las opciones disponibles.");
                return 2;
            }
        }

        if (hostRunner != null)
        {
            return hostRunner(args, false);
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

    private static bool IsKnownHostSwitch(string arg)
    {
        string key = arg.Split('=', 2)[0];
        return string.Equals(key, "--environment", StringComparison.OrdinalIgnoreCase)
            || string.Equals(key, "--contentRoot", StringComparison.OrdinalIgnoreCase)
            || string.Equals(key, "--applicationName", StringComparison.OrdinalIgnoreCase);
    }

    private static int RunConsole(string[] args, Func<string[], bool, int>? hostRunner = null)
    {
        Console.WriteLine("==================================================");
        Console.WriteLine($"  LockSuite Service {Version} — Modo Consola      ");
        Console.WriteLine("==================================================");

        bool testWfp = args.Contains("--test-wfp", StringComparer.OrdinalIgnoreCase);
        if (testWfp)
        {
            Console.WriteLine("AVISO: Modo --test-wfp activo con auto-rollback en 30s.");
        }

        if (hostRunner != null)
        {
            return hostRunner(args, testWfp);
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
                services.AddSingleton<BrowserExtensionPolicyManager>();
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
                services.AddSingleton<UpdateManager>(sp => new UpdateManager(
                    sp.GetRequiredService<ILogger<UpdateManager>>(),
                    null,
                    sp.GetRequiredService<DnsResolver>()));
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
                    sp.GetRequiredService<FeedbackManager>(),
                    sp.GetRequiredService<UpdateManager>(),
                    sp.GetRequiredService<BrowserExtensionPolicyManager>()));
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
                    testWfpMode: testWfpMode,
                    extensionPolicyManager: sp.GetRequiredService<BrowserExtensionPolicyManager>()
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
            else
            {
                Console.Error.WriteLine($"Opción desconocida en --set-trial: '{args[i]}'");
                return 2;
            }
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
        Action<string>? log = null,
        Action<int>? sleepMs = null)
    {
        sleepMs ??= Thread.Sleep;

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

        // 1072 = ERROR_SERVICE_MARKED_FOR_DELETE (otra instancia de services.msc o cierre previo aún reteniendo el handle).
        for (int attempt = 0; createRes.ExitCode == 1072 && attempt < 5; attempt++)
        {
            LogLine($"El servicio '{ServiceName}' está marcado para eliminación (1072); reintentando ({attempt + 1}/5)...");
            sleepMs(1000);
            createRes = runSc(scArgs);
        }

        if (createRes.ExitCode == 1072)
        {
            LogErr($"El servicio '{ServiceName}' sigue marcado para eliminación (código 1072). Cerrá services.msc / Visor de Eventos o reiniciá Windows.");
            return 1072;
        }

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
        return UninstallServiceCore(RunScDetailed, Thread.Sleep, KillOtherServiceProcesses, ResetWfp, AppendCliLog, ClearManagedBrowserExtensions);
    }

    private static void ClearManagedBrowserExtensions()
    {
        try
        {
            using var lf = CreateCliLoggerFactory();
            var mgr = new BrowserExtensionPolicyManager(lf.CreateLogger<BrowserExtensionPolicyManager>());
            mgr.ClearManagedPolicies();
        }
        catch { /* best-effort */ }
    }

    internal static int UninstallServiceCore(
        Func<string, (int ExitCode, string StdOut, string StdErr)> runSc,
        Action<int> sleepMs,
        Action? killServiceProcess = null,
        Func<int>? resetWfp = null,
        Action<string>? log = null,
        Action? clearBrowserExtensions = null)
    {
        log?.Invoke($"Desinstalando servicio '{ServiceName}'...");
        Console.WriteLine($"Desinstalando servicio '{ServiceName}'...");

        // Deshabilitar auto-recuperación ANTES de detener/matar/borrar para evitar que SCM lo reinicie.
        var failReset = runSc($"failure {ServiceName} reset= 0 actions= \"\"");
        if (failReset.ExitCode == 1060)
        {
            log?.Invoke($"Servicio '{ServiceName}' no existe en SCM (1060); ejecutando limpieza de red.");
            resetWfp?.Invoke();
            clearBrowserExtensions?.Invoke();
            return 0;
        }
        _ = runSc($"failureflag {ServiceName} 0");

        int stopRc = StopServiceCore(runSc, sleepMs, log);
        if (stopRc != 0)
        {
            var q = runSc($"query {ServiceName}");
            if (q.ExitCode != 1060 && !q.StdOut.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
            {
                log?.Invoke($"ADVERTENCIA: '{ServiceName}' no se detuvo tras 35 s (rc={stopRc}); terminando proceso restante.");
                try { killServiceProcess?.Invoke(); } catch { }
                sleepMs(500);
            }
        }

        var delRes = runSc($"delete {ServiceName}");
        log?.Invoke($"sc delete {ServiceName} -> {delRes.ExitCode}");

        // Limpieza de artefactos de red y políticas de extensiones por si la parada no alcanzó a revertirlos.
        resetWfp?.Invoke();
        clearBrowserExtensions?.Invoke();

        // 1060 = ERROR_SERVICE_DOES_NOT_EXIST
        return (delRes.ExitCode == 0 || delRes.ExitCode == 1060) ? 0 : delRes.ExitCode;
    }

    private static void KillOtherServiceProcesses()
    {
        try
        {
            string procName = Path.GetFileNameWithoutExtension(Environment.ProcessPath) ?? "LockSuite.Service";
            int selfPid = Environment.ProcessId;
            foreach (var proc in Process.GetProcessesByName(procName))
            {
                using (proc)
                {
                    if (proc.Id == selfPid) continue;
                    try { proc.Kill(entireProcessTree: true); } catch { }
                }
            }
        }
        catch { /* best-effort */ }
    }

    private static int StartServiceCommand()
    {
        return StartServiceCore(RunScDetailed, Thread.Sleep, AppendCliLog);
    }

    internal static int StartServiceCore(
        Func<string, (int ExitCode, string StdOut, string StdErr)> runSc,
        Action<int> sleepMs,
        Action<string>? log = null)
    {
        log?.Invoke($"Iniciando servicio '{ServiceName}'...");
        Console.WriteLine($"Iniciando servicio '{ServiceName}'...");

        for (int startAttempt = 1; startAttempt <= 3; startAttempt++)
        {
            var startRes = runSc($"start {ServiceName}");
            // 1056 = ERROR_SERVICE_ALREADY_RUNNING
            if (startRes.ExitCode != 0 && startRes.ExitCode != 1056)
            {
                // 1053 = timeout, 1061 = no acepta controles aún, 1072 = marcado para eliminación (transitorio tras cierre/upgrade)
                if ((startRes.ExitCode == 1053 || startRes.ExitCode == 1061 || startRes.ExitCode == 1072) && startAttempt < 3)
                {
                    log?.Invoke($"ADVERTENCIA: sc.exe start devolvió código transitorio {startRes.ExitCode} (intento {startAttempt}/3); reintentando...");
                    sleepMs(1500);
                    continue;
                }

                string msg = $"sc.exe start falló con código {startRes.ExitCode}. {startRes.StdOut} {startRes.StdErr}".Trim();
                log?.Invoke("ERROR: " + msg);
                Console.Error.WriteLine(msg);
                return startRes.ExitCode;
            }

            bool stoppedPrematurely = false;
            // Esperar hasta 25 s (50 * 500 ms) a que salga de START_PENDING y confirme RUNNING.
            for (int i = 0; i < 50; i++)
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
                    if (i == 0)
                    {
                        sleepMs(500);
                        continue;
                    }

                    log?.Invoke($"ADVERTENCIA: el servicio '{ServiceName}' figuró STOPPED tras start (intento {startAttempt}/3).\n{q.StdOut}");
                    stoppedPrematurely = true;
                    break;
                }
                sleepMs(500);
            }

            if (stoppedPrematurely)
            {
                if (startAttempt < 3)
                {
                    sleepMs(1500);
                    continue;
                }

                log?.Invoke($"ERROR: el servicio '{ServiceName}' se detuvo inmediatamente tras intentar iniciarse.");
                Console.Error.WriteLine($"El servicio '{ServiceName}' se detuvo inmediatamente tras iniciar.");
                return 1;
            }

            string timeoutMsg = $"ERROR: '{ServiceName}' siguió en START_PENDING y no alcanzó RUNNING tras 25 s.";
            log?.Invoke(timeoutMsg);
            Console.Error.WriteLine(timeoutMsg);
            return 1;
        }

        return 1;
    }

    private static int StopServiceCommand()
    {
        return StopServiceCore(RunScDetailed, Thread.Sleep, AppendCliLog);
    }

    internal static int StopServiceCore(
        Func<string, (int ExitCode, string StdOut, string StdErr)> runSc,
        Action<int> sleepMs,
        Action<string>? log = null)
    {
        log?.Invoke($"Deteniendo servicio '{ServiceName}'...");
        Console.WriteLine($"Deteniendo servicio '{ServiceName}'...");

        var stopRes = runSc($"stop {ServiceName}");
        // 1060 = ERROR_SERVICE_DOES_NOT_EXIST, 1062 = ERROR_SERVICE_NOT_ACTIVE (ya estaba detenido)
        if (stopRes.ExitCode == 1060 || stopRes.ExitCode == 1062)
        {
            log?.Invoke($"StopServiceCore: servicio ya detenido o inexistente (rc={stopRes.ExitCode}).");
            return 0;
        }
        if (stopRes.ExitCode != 0)
        {
            string msg = $"sc.exe stop falló con código {stopRes.ExitCode}. {stopRes.StdOut} {stopRes.StdErr}".Trim();
            log?.Invoke("ERROR: " + msg);
            Console.Error.WriteLine(msg);
            return stopRes.ExitCode;
        }

        // Esperar hasta 35 s (70 * 500 ms) a que el servicio termine de limpiar WFP/NRPT y pase a STOPPED.
        for (int i = 0; i < 70; i++)
        {
            var q = runSc($"query {ServiceName}");
            if (q.ExitCode == 1060)
            {
                log?.Invoke($"Servicio '{ServiceName}' ya no existe en SCM (1060).");
                return 0;
            }
            if (q.ExitCode != 0)
            {
                log?.Invoke($"ERROR: sc.exe query durante stop devolvió {q.ExitCode}");
                return q.ExitCode;
            }
            if (q.StdOut.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
            {
                log?.Invoke($"Servicio '{ServiceName}' detenido correctamente (STOPPED).");
                return 0;
            }
            sleepMs(500);
        }

        log?.Invoke($"ERROR: tiempo de espera agotado (35 s) esperando a que '{ServiceName}' pase a STOPPED.");
        Console.Error.WriteLine($"Tiempo de espera agotado deteniendo '{ServiceName}'.");
        return 1;
    }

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
        => AppendCliLogToDirectory(message, logsDirOverride: null);

    internal static void AppendCliLogToDirectory(string message, string? logsDirOverride)
    {
        Mutex? mutex = null;
        bool acquired = false;
        try
        {
            string logsDir;
            if (!string.IsNullOrWhiteSpace(logsDirOverride))
            {
                logsDir = logsDirOverride;
            }
            else
            {
                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (string.IsNullOrWhiteSpace(programData)) return;
                logsDir = Path.Combine(programData, "LockSuite", "logs");
            }

            Directory.CreateDirectory(logsDir);
            string logPath = Path.Combine(logsDir, "cli.log");

            mutex = new Mutex(false, @"Local\LockSuiteCliLogMutex");
            try
            {
                acquired = mutex.WaitOne(1000);
            }
            catch (AbandonedMutexException)
            {
                acquired = true;
            }

            if (File.Exists(logPath) && new FileInfo(logPath).Length > 512 * 1024)
            {
                string backupPath = logPath + ".bak";
                File.Move(logPath, backupPath, overwrite: true);
            }
            string line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz} [v{Version}] {message}{Environment.NewLine}";
            using var fs = new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            using var writer = new StreamWriter(fs);
            writer.Write(line);
        }
        catch
        {
            // Best-effort: nunca falla un comando CLI si no puede escribir logs (p. ej. sin elevación).
        }
        finally
        {
            if (acquired && mutex != null)
            {
                try { mutex.ReleaseMutex(); } catch { }
            }
            mutex?.Dispose();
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
