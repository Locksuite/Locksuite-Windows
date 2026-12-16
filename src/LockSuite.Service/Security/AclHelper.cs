using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Security;

/// <summary>
/// Provee utilidades para endurecer los permisos NTFS del directorio %ProgramData%\LockSuite.
/// Elimina la herencia de C:\ProgramData y restringe el acceso exclusivamente a SYSTEM y Administradores.
/// </summary>
public static class AclHelper
{
    private const string RestrictedGrantArgs = "/inheritance:r /grant:r \"*S-1-5-18:(OI)(CI)F\" \"*S-1-5-32-544:(OI)(CI)F\"";
    private const int IcaclsTimeoutMs = 15_000;

    public static void SecureProgramDataDirectory(ILogger? logger = null)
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

            if (!ApplyRestrictedDirectoryAcl(locksuiteDir, null, logger))
            {
                logger?.LogWarning("No se pudieron endurecer completamente los permisos NTFS en '{Dir}'.", locksuiteDir);
            }
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Error al asegurar permisos NTFS de ProgramData\\LockSuite.");
        }
    }

    /// <summary>
    /// Aplica ACL restrictiva en DOS pasos (sin combinar /inheritance:r + /grant:r + /T en un solo
    /// comando: en Windows esa combinacion borra la DACL de los archivos existentes dejandolos
    /// con Acceso denegado incluso para SYSTEM y Administradores).
    /// </summary>
    internal static bool ApplyRestrictedDirectoryAcl(string targetDir, string? grantArgsOverride = null, ILogger? logger = null)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return true;
        if (string.IsNullOrWhiteSpace(targetDir) || !Directory.Exists(targetDir)) return false;

        string icaclsPath = Path.Combine(Environment.SystemDirectory, "icacls.exe");
        if (!File.Exists(icaclsPath)) return false;

        string grantArgs = string.IsNullOrWhiteSpace(grantArgsOverride) ? RestrictedGrantArgs : grantArgsOverride;

        // Paso 1: quitar herencia y fijar ACEs heredables (OI)(CI) únicamente en la carpeta raíz (SIN /T).
        if (!RunIcacls(icaclsPath, $"\"{targetDir}\" {grantArgs}", logger))
        {
            return false;
        }

        // Paso 2: si ya existen archivos o subcarpetas dentro, restablecer su herencia (/reset /T)
        // para que hereden la ACL de targetDir (y reparar archivos que hubieran quedado con DACL vacía).
        if (Directory.EnumerateFileSystemEntries(targetDir).Any())
        {
            return RunIcacls(icaclsPath, $"\"{Path.Combine(targetDir, "*")}\" /reset /T", logger);
        }

        return true;
    }

    private static bool RunIcacls(string icaclsPath, string arguments, ILogger? logger)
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
            if (!proc.WaitForExit(IcaclsTimeoutMs))
            {
                try { proc.Kill(true); } catch { }
                logger?.LogWarning("icacls.exe superó el tiempo de espera ({Ms} ms) para: {Args}", IcaclsTimeoutMs, arguments);
                return false;
            }
            System.Threading.Tasks.Task.WhenAll(outTask, errTask).Wait(500);
            if (proc.ExitCode != 0)
            {
                string err = errTask.IsCompletedSuccessfully ? errTask.Result.Trim() : string.Empty;
                logger?.LogWarning("icacls.exe devolvió código {Code} para '{Args}': {Error}", proc.ExitCode, arguments, err);
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Error ejecutando icacls.exe ({Args})", arguments);
            return false;
        }
    }
}
