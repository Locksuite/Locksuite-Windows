using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;

namespace LockSuite.UI;

/// <summary>
/// Interaction logic for App.xaml
/// </summary>
public partial class App : Application
{
    private const string SingleInstanceMutexName = @"Local\LockSuite_UI_SingleInstance";
    private const string ShowSignalEventName = @"Local\LockSuite_UI_ShowSignal";
    private static readonly object CrashLogLock = new();

    private Mutex? _singleInstanceMutex;
    private bool _ownsMutex;
    private EventWaitHandle? _showSignal;
    private ManualResetEvent? _exitSignal;
    private Thread? _signalListenerThread;
    private int _crashDialogShown;

    protected override void OnStartup(StartupEventArgs e)
    {
        _singleInstanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out bool createdNew);
        _ownsMutex = createdNew;

        if (!createdNew)
        {
            _singleInstanceMutex.Dispose();
            _singleInstanceMutex = null;

            bool signaled = false;
            try
            {
                using var evt = EventWaitHandle.OpenExisting(ShowSignalEventName);
                signaled = evt.Set();
            }
            catch
            {
                // Si la instancia anterior todavía está iniciando o cerrando, ignorar silenciosamente.
            }

            if (!signaled)
            {
                MessageBox.Show(
                    "LockSuite ya está abierto. Revisá la barra de tareas o el ícono junto al reloj.",
                    "LockSuite Windows",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }

            Shutdown(0);
            return;
        }

        HookGlobalExceptionHandlers();
        StartShowSignalListener();

        SessionEnding += (_, _) =>
        {
            if (MainWindow is MainWindow mw)
            {
                mw.NotifySessionEnding();
            }
        };

        base.OnStartup(e);
    }

    private void HookGlobalExceptionHandlers()
    {
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogUiException("DispatcherUnhandledException", e.Exception);
        ShowCrashNoticeOnce(e.Exception);
        e.Handled = true;
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        LogUiException("AppDomain.UnhandledException", e.ExceptionObject as Exception);
        if (e.IsTerminating)
        {
            ShowCrashNoticeOnce(e.ExceptionObject as Exception);
        }
    }

    private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        LogUiException("TaskScheduler.UnobservedTaskException", e.Exception);
        e.SetObserved();
    }

    private void ShowCrashNoticeOnce(Exception? ex)
    {
        if (Interlocked.Exchange(ref _crashDialogShown, 1) != 0) return;
        try
        {
            string msg = ex != null
                ? $"Se produjo un error inesperado en la interfaz de LockSuite:\n\n{ex.Message}\n\nEl detalle fue guardado en %LocalAppData%\\LockSuite\\logs\\ui-crash.log."
                : "Se produjo un error inesperado en la interfaz de LockSuite. El detalle fue guardado en ui-crash.log.";

            if (Dispatcher.CheckAccess())
            {
                MessageBox.Show(msg, "LockSuite Windows", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            else
            {
                Dispatcher.BeginInvoke(() =>
                    MessageBox.Show(msg, "LockSuite Windows", MessageBoxButton.OK, MessageBoxImage.Error));
            }
        }
        catch
        {
            // Best-effort
        }
    }

    public static void LogUiException(string source, Exception? ex)
    {
        try
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData)) return;

            string logDir = Path.Combine(localAppData, "LockSuite", "logs");
            Directory.CreateDirectory(logDir);
            string logPath = Path.Combine(logDir, "ui-crash.log");

            lock (CrashLogLock)
            {
                if (File.Exists(logPath) && new FileInfo(logPath).Length > 512 * 1024)
                {
                    File.Move(logPath, logPath + ".bak", overwrite: true);
                }

                var sb = new StringBuilder();
                sb.AppendLine($"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}] {source}");
                if (ex != null)
                {
                    sb.AppendLine(ex.ToString());
                }
                sb.AppendLine(new string('-', 60));
                File.AppendAllText(logPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
        }
        catch
        {
            // Best-effort: nunca falla el logger.
        }
    }

    private void StartShowSignalListener()
    {
        try
        {
            _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, ShowSignalEventName);
            _exitSignal = new ManualResetEvent(false);

            _signalListenerThread = new Thread(() =>
            {
                try
                {
                    var handles = new WaitHandle[] { _showSignal, _exitSignal };
                    while (true)
                    {
                        int idx = WaitHandle.WaitAny(handles);
                        if (idx == 1) break; // _exitSignal

                        Dispatcher.BeginInvoke(() =>
                        {
                            if (MainWindow is MainWindow mw)
                            {
                                mw.BringToFrontFromSignal();
                            }
                        });
                    }
                }
                catch
                {
                    // Cierre ordenado
                }
            })
            {
                IsBackground = true,
                Name = "LockSuiteShowSignalListener"
            };
            _signalListenerThread.Start();
        }
        catch
        {
            // Best-effort
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            _exitSignal?.Set();
            _signalListenerThread?.Join(500);
        }
        catch { }

        _showSignal?.Dispose();
        _showSignal = null;
        _exitSignal?.Dispose();
        _exitSignal = null;

        if (_singleInstanceMutex != null)
        {
            if (_ownsMutex)
            {
                try { _singleInstanceMutex.ReleaseMutex(); }
                catch (ApplicationException) { }
            }

            _singleInstanceMutex.Dispose();
            _singleInstanceMutex = null;
        }

        base.OnExit(e);
    }
}

