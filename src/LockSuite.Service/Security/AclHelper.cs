using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;

namespace LockSuite.Service.Security;

/// <summary>
/// Provee utilidades para endurecer los permisos NTFS del directorio %ProgramData%\LockSuite.
/// Elimina la herencia de C:\ProgramData y restringe el acceso exclusivamente a SYSTEM y Administradores.
/// </summary>
public static class AclHelper
{
    private const string RestrictedGrantArgs = "/inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\"";

    public static void SecureProgramDataDirectory()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;

        try
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string locksuiteDir = Path.Combine(programData, "LockSuite");
            if (!Directory.Exists(locksuiteDir))
            {
                Directory.CreateDirectory(locksuiteDir);
            }

            ApplyRestrictedDirectoryAcl(locksuiteDir);
        }
        catch
        {
            // Best-effort: no interrumpe el arranque del servicio si icacls falla
        }
    }

    /// <summary>
    /// Aplica ACL restrictiva en DOS pasos (sin combinar /inheritance:r + /grant:r + /T en un solo
    /// comando: en Windows esa combinacion borra la DACL de los archivos existentes dejandolos
    /// con Acceso denegado incluso para SYSTEM y Administradores).
    /// </summary>
    internal static bool ApplyRestrictedDirectoryAcl(string targetDir, string? grantArgsOverride = null)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return true;
        if (string.IsNullOrWhiteSpace(targetDir) || !Directory.Exists(targetDir)) return false;

        string icaclsPath = Path.Combine(Environment.SystemDirectory, "icacls.exe");
        if (!File.Exists(icaclsPath)) return false;

        string grantArgs = string.IsNullOrWhiteSpace(grantArgsOverride) ? RestrictedGrantArgs : grantArgsOverride;

        // Paso 1: quitar herencia y fijar ACEs heredables (OI)(CI) únicamente en la carpeta raíz (SIN /T).
        if (!RunIcacls(icaclsPath, $"\"{targetDir}\" {grantArgs}"))
        {
            return false;
        }

        // Paso 2: si ya existen archivos o subcarpetas dentro, restablecer su herencia (/reset /T)
        // para que hereden la ACL de targetDir (y reparar archivos que hubieran quedado con DACL vacía).
        if (Directory.EnumerateFileSystemEntries(targetDir).Any())
        {
            return RunIcacls(icaclsPath, $"\"{Path.Combine(targetDir, "*")}\" /reset /T");
        }

        return true;
    }

    private static bool RunIcacls(string icaclsPath, string arguments)
    {
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = icaclsPath,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };

            using var proc = Process.Start(startInfo);
            if (proc == null) return false;
            var outTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(5000))
            {
                try { proc.Kill(true); } catch { }
                return false;
            }
            System.Threading.Tasks.Task.WhenAll(outTask, errTask).Wait(500);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}
