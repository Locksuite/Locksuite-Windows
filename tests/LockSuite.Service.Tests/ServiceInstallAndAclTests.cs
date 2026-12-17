using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using LockSuite.Service.Security;
using Xunit;

namespace LockSuite.Service.Tests;

public class ServiceInstallAndAclTests : IDisposable
{
    private readonly string _tempDir;

    public ServiceInstallAndAclTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "ls_acl_cli_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                // Restaurar herencia antes de limpiar por si un paso falló a mitad
                string icacls = Path.Combine(Environment.SystemDirectory, "icacls.exe");
                if (OperatingSystem.IsWindows() && File.Exists(icacls))
                {
                    using var p = Process.Start(new ProcessStartInfo
                    {
                        FileName = icacls,
                        Arguments = $"\"{_tempDir}\" /reset /T",
                        UseShellExecute = false,
                        CreateNoWindow = true
                    });
                    p?.WaitForExit(3000);
                }
                Directory.Delete(_tempDir, true);
            }
        }
        catch { }
    }

    [Fact]
    public void ApplyRestrictedDirectoryAcl_PreservesReadAccessOnPreexistingFiles_AndRepairsEmptyDacl()
    {
        if (!OperatingSystem.IsWindows()) return;

        string subDir = Path.Combine(_tempDir, "service");
        string nestedDir = Path.Combine(subDir, "sub");
        Directory.CreateDirectory(nestedDir);

        string exeFile = Path.Combine(subDir, "LockSuite.Service.exe");
        string nestedFile = Path.Combine(nestedDir, "nested.dll");
        File.WriteAllText(exeFile, "service-binary");
        File.WriteAllText(nestedFile, "nested-binary");

        string? currentUser = WindowsIdentity.GetCurrent().Name;
        Assert.False(string.IsNullOrWhiteSpace(currentUser));
        string grantArgs = $"/inheritance:r /grant:r \"{currentUser}:(OI)(CI)F\"";

        // 1. Reproducir el bug de icacls (/inheritance:r + /grant:r + /T en un solo comando):
        // deja los archivos existentes con DACL vacía -> UnauthorizedAccessException al leerlos.
        string icacls = Path.Combine(Environment.SystemDirectory, "icacls.exe");
        using (var buggyProc = Process.Start(new ProcessStartInfo
        {
            FileName = icacls,
            Arguments = $"\"{subDir}\" {grantArgs} /T",
            UseShellExecute = false,
            CreateNoWindow = true
        }))
        {
            buggyProc!.WaitForExit(5000);
        }

        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllText(exeFile));

        // 2. Ahora ApplyRestrictedDirectoryAcl (en dos pasos) debe reparar el archivo y subcarpetas
        // manteniendo herencia bloqueada en la carpeta raíz.
        bool ok = AclHelper.ApplyRestrictedDirectoryAcl(subDir, grantArgs);
        Assert.True(ok);

        Assert.Equal("service-binary", File.ReadAllText(exeFile));
        Assert.Equal("nested-binary", File.ReadAllText(nestedFile));
    }

    [Fact]
    public void ApplyRestrictedDirectoryAcl_EmptyDirectory_Succeeds()
    {
        if (!OperatingSystem.IsWindows()) return;

        string emptyDir = Path.Combine(_tempDir, "empty");
        Directory.CreateDirectory(emptyDir);

        string currentUser = WindowsIdentity.GetCurrent().Name;
        string grantArgs = $"/inheritance:r /grant:r \"{currentUser}:(OI)(CI)F\"";

        Assert.True(AclHelper.ApplyRestrictedDirectoryAcl(emptyDir, grantArgs));
    }

    [Fact]
    public void InstallServiceCore_CreateSuccess_VerifiesAndReturnsZero()
    {
        var calls = new List<string>();
        int rc = Program.InstallServiceCore(@"C:\Program Files\LockSuite\service\LockSuite.Service.exe", args =>
        {
            calls.Add(args);
            return (0, "OK", "");
        });

        Assert.Equal(0, rc);
        Assert.Contains(calls, c => c.StartsWith("create LockSuiteService ", StringComparison.Ordinal));
        Assert.Contains(calls, c => c.StartsWith("query LockSuiteService", StringComparison.Ordinal));
    }

    [Fact]
    public void InstallServiceCore_CreateFailsAccessDeniedAndServiceMissing_ReturnsNonZero()
    {
        var calls = new List<string>();
        int rc = Program.InstallServiceCore(@"C:\Program Files\LockSuite\service\LockSuite.Service.exe", args =>
        {
            calls.Add(args);
            if (args.StartsWith("create ", StringComparison.Ordinal))
                return (5, "", "Acceso denegado.");
            if (args.StartsWith("query ", StringComparison.Ordinal))
                return (1060, "", "El servicio especificado no existe.");
            return (0, "", "");
        });

        Assert.Equal(5, rc);
        Assert.DoesNotContain(calls, c => c.StartsWith("config ", StringComparison.Ordinal));
    }

    [Fact]
    public void InstallServiceCore_ServiceAlreadyExists1073_RunsConfigAndReturnsZero()
    {
        var calls = new List<string>();
        int rc = Program.InstallServiceCore(@"C:\Program Files\LockSuite\service\LockSuite.Service.exe", args =>
        {
            calls.Add(args);
            if (args.StartsWith("create ", StringComparison.Ordinal))
                return (1073, "", "El servicio especificado ya existe.");
            return (0, "ESTADO: 1 STOPPED", "");
        });

        Assert.Equal(0, rc);
        Assert.Contains(calls, c => c.StartsWith("config LockSuiteService ", StringComparison.Ordinal));
        Assert.Contains(calls, c => c.StartsWith("query LockSuiteService", StringComparison.Ordinal));
    }

    [Fact]
    public void InstallServiceCore_ConfigFailsOnUpgrade_ReturnsError()
    {
        int rc = Program.InstallServiceCore(@"C:\Program Files\LockSuite\service\LockSuite.Service.exe", args =>
        {
            if (args.StartsWith("create ", StringComparison.Ordinal)) return (1073, "", "");
            if (args.StartsWith("config ", StringComparison.Ordinal)) return (5, "", "Acceso denegado.");
            return (0, "", "");
        });

        Assert.Equal(5, rc);
    }

    [Fact]
    public void StartServiceCore_RunningOrAlreadyRunning1056_ReturnsZero()
    {
        int rc = Program.StartServiceCore(args =>
        {
            if (args.StartsWith("start ", StringComparison.Ordinal)) return (1056, "", "");
            return (0, "ESTADO : 4 RUNNING", "");
        }, _ => { });

        Assert.Equal(0, rc);
    }

    [Fact]
    public void StartServiceCore_StopsImmediatelyAfterStart_ReturnsNonZero()
    {
        int rc = Program.StartServiceCore(args =>
        {
            if (args.StartsWith("start ", StringComparison.Ordinal)) return (0, "", "");
            return (0, "ESTADO : 1 STOPPED", "");
        }, _ => { });

        Assert.NotEqual(0, rc);
    }

    [Fact]
    public void StartServiceCore_ServiceMissing1060_Returns1060()
    {
        int rc = Program.StartServiceCore(_ => (1060, "", "No existe"), _ => { });
        Assert.Equal(1060, rc);
    }

    [Fact]
    public void StartServiceCore_StartPendingTimeout50Attempts_ReturnsNonZero()
    {
        int queries = 0;
        int rc = Program.StartServiceCore(args =>
        {
            if (args.StartsWith("start ", StringComparison.Ordinal)) return (0, "", "");
            queries++;
            return (0, "ESTADO : 2 START_PENDING", "");
        }, _ => { });

        Assert.Equal(50, queries);
        Assert.NotEqual(0, rc);
    }

    [Fact]
    public void StartServiceCore_RetriesOnTransient1061_AndSucceeds()
    {
        int startCalls = 0;
        int rc = Program.StartServiceCore(args =>
        {
            if (args.StartsWith("start ", StringComparison.Ordinal))
            {
                startCalls++;
                return startCalls < 3 ? (1061, "", "No acepta controles") : (0, "", "");
            }
            return (0, "ESTADO : 4 RUNNING", "");
        }, _ => { });

        Assert.Equal(0, rc);
        Assert.Equal(3, startCalls);
    }

    [Fact]
    public void StartServiceCore_ToleratesInitialStoppedOnFirstPoll_ThenRunning()
    {
        int startCalls = 0;
        int queries = 0;
        int rc = Program.StartServiceCore(args =>
        {
            if (args.StartsWith("start ", StringComparison.Ordinal))
            {
                startCalls++;
                return (0, "", "");
            }
            queries++;
            return queries == 1
                ? (0, "ESTADO : 1 STOPPED", "")
                : (0, "ESTADO : 4 RUNNING", "");
        }, _ => { });

        Assert.Equal(0, rc);
        Assert.Equal(1, startCalls);
        Assert.Equal(2, queries);
    }

    [Fact]
    public void InstallServiceCore_MarkedForDelete1072_RetriesAndFailsCleanlyWithoutConfig()
    {
        var calls = new List<string>();
        int rc = Program.InstallServiceCore(@"C:\Program Files\LockSuite\service\LockSuite.Service.exe", args =>
        {
            calls.Add(args);
            return (1072, "", "Marcado para eliminación.");
        }, sleepMs: _ => { });

        Assert.Equal(1072, rc);
        Assert.Equal(6, calls.Count); // 1 inicial + 5 reintentos
        Assert.DoesNotContain(calls, c => c.StartsWith("config ", StringComparison.Ordinal));
    }

    [Fact]
    public void InstallServiceCore_MarkedForDelete1072_SucceedsWhenSubsequentRetryPasses()
    {
        int createAttempts = 0;
        int rc = Program.InstallServiceCore(@"C:\Program Files\LockSuite\service\LockSuite.Service.exe", args =>
        {
            if (args.StartsWith("create ", StringComparison.Ordinal))
            {
                createAttempts++;
                return createAttempts < 3 ? (1072, "", "") : (0, "OK", "");
            }
            return (0, "OK", "");
        }, sleepMs: _ => { });

        Assert.Equal(0, rc);
        Assert.Equal(3, createAttempts);
    }

    [Fact]
    public void StopServiceCore_Handles1060And1062_AndWaitsAcrossStopPending()
    {
        Assert.Equal(0, Program.StopServiceCore(_ => (1060, "", ""), _ => { }));
        Assert.Equal(0, Program.StopServiceCore(_ => (1062, "", ""), _ => { }));

        int qCount = 0;
        int rcStopped = Program.StopServiceCore(args =>
        {
            if (args.StartsWith("stop ", StringComparison.Ordinal)) return (0, "", "");
            qCount++;
            return qCount < 3 ? (0, "ESTADO : 3 STOP_PENDING", "") : (0, "ESTADO : 1 STOPPED", "");
        }, _ => { });
        Assert.Equal(0, rcStopped);
        Assert.Equal(3, qCount);

        int timeoutQueries = 0;
        int rcTimeout = Program.StopServiceCore(args =>
        {
            if (args.StartsWith("stop ", StringComparison.Ordinal)) return (0, "", "");
            timeoutQueries++;
            return (0, "ESTADO : 3 STOP_PENDING", "");
        }, _ => { });
        Assert.NotEqual(0, rcTimeout);
        Assert.Equal(70, timeoutQueries); // 70 * 500ms = 35s
    }

    [Fact]
    public void UninstallServiceCore_DisablesFailureRecoveryBeforeDelete_KillsOnTimeout_AndResetsWfp()
    {
        var calls = new List<string>();
        bool killed = false;
        bool wfpReset = false;

        int rc = Program.UninstallServiceCore(
            args =>
            {
                calls.Add(args);
                if (args.StartsWith("stop ", StringComparison.Ordinal)) return (0, "", "");
                if (args.StartsWith("query ", StringComparison.Ordinal)) return (0, "ESTADO : 4 RUNNING", "");
                return (0, "", "");
            },
            _ => { },
            killServiceProcess: () => killed = true,
            resetWfp: () => { wfpReset = true; return 0; });

        Assert.Equal(0, rc);
        Assert.True(killed);
        Assert.True(wfpReset);

        int failureIdx = calls.FindIndex(c => c.StartsWith("failure LockSuiteService reset= 0", StringComparison.Ordinal));
        int flagIdx = calls.FindIndex(c => c.StartsWith("failureflag LockSuiteService 0", StringComparison.Ordinal));
        int deleteIdx = calls.FindIndex(c => c.StartsWith("delete LockSuiteService", StringComparison.Ordinal));
        Assert.True(failureIdx >= 0);
        Assert.True(flagIdx > failureIdx);
        Assert.True(deleteIdx > flagIdx);
    }

    [Fact]
    public void DispatchMain_RejectsUnknownFlagsWithExitCode2()
    {
        bool hostStarted = false;
        int rc1 = Program.DispatchMain(new[] { "--flag-desconocido" }, (_, _) => { hostStarted = true; return 0; });
        int rc2 = Program.DispatchMain(new[] { "-x" }, (_, _) => { hostStarted = true; return 0; });
        int rcHelp = Program.DispatchMain(new[] { "--help" }, (_, _) => { hostStarted = true; return 0; });

        Assert.Equal(2, rc1);
        Assert.Equal(2, rc2);
        Assert.Equal(0, rcHelp);
        Assert.False(hostStarted);
    }

    [Fact]
    public void AppendCliLogToDirectory_RotatesOver512Kb_AndHandlesConcurrency()
    {
        string logsDir = Path.Combine(_tempDir, "clilog");
        Directory.CreateDirectory(logsDir);
        string logPath = Path.Combine(logsDir, "cli.log");

        // Pre-cargar >512 KB para disparar rotación a cli.log.bak
        File.WriteAllText(logPath, new string('X', 520 * 1024));

        System.Threading.Tasks.Parallel.For(0, 12, i =>
        {
            Program.AppendCliLogToDirectory($"msg-{i}", logsDir);
        });

        Assert.True(File.Exists(logPath + ".bak"));
        Assert.True(File.Exists(logPath));
        string current = File.ReadAllText(logPath);
        Assert.Contains("msg-", current);
    }
}
