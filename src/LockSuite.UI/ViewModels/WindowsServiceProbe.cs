using System;
using System.Runtime.InteropServices;

namespace LockSuite.UI.ViewModels;

public enum WindowsServiceState
{
    Unknown = 0,
    NotInstalled = 1,
    Stopped = 2,
    StartPending = 3,
    StopPending = 4,
    Running = 5,
    AccessDenied = 6
}

/// <summary>
/// Consulta de solo lectura al Service Control Manager (SCM) para distinguir si LockSuiteService
/// no está instalado (ERROR 1060), está detenido, está iniciando o está en ejecución pero falló IPC.
/// Funciona sin elevación de administrador.
/// </summary>
internal static class WindowsServiceProbe
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ErrorAccessDenied = 5;
    private const int ErrorServiceDoesNotExist = 1060;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr scManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr service, out SERVICE_STATUS status);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    public static WindowsServiceState QueryState(string serviceName = "LockSuiteService")
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(serviceName))
            return WindowsServiceState.Unknown;

        IntPtr scm = IntPtr.Zero;
        IntPtr svc = IntPtr.Zero;
        try
        {
            scm = OpenSCManagerW(null, null, ScManagerConnect);
            if (scm == IntPtr.Zero)
            {
                return Marshal.GetLastWin32Error() == ErrorAccessDenied
                    ? WindowsServiceState.AccessDenied
                    : WindowsServiceState.Unknown;
            }

            svc = OpenServiceW(scm, serviceName, ServiceQueryStatus);
            if (svc == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                if (err == ErrorServiceDoesNotExist) return WindowsServiceState.NotInstalled;
                if (err == ErrorAccessDenied) return WindowsServiceState.AccessDenied;
                return WindowsServiceState.Unknown;
            }

            if (!QueryServiceStatus(svc, out var st))
                return WindowsServiceState.Unknown;

            return st.dwCurrentState switch
            {
                1 => WindowsServiceState.Stopped,
                2 => WindowsServiceState.StartPending,
                3 => WindowsServiceState.StopPending,
                4 => WindowsServiceState.Running,
                _ => WindowsServiceState.Unknown
            };
        }
        catch
        {
            return WindowsServiceState.Unknown;
        }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            if (scm != IntPtr.Zero) CloseServiceHandle(scm);
        }
    }
}
