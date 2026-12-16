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
}
