using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Core;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Trial;

/// <summary>
/// Gestiona el "modo de prueba". Persiste trial.json en
/// %ProgramData%\LockSuite\config\, calcula el estado contra el reloj y ejecuta
/// la decisión final.
///
/// Flujo normal (EndAction=Prompt): el período corre; al vencer, el estado pasa a
/// AwaitingDecision y la GUI pregunta al usuario si conservar o quitar.
///   - "Conservar" -> queda permanente (Enabled=false). Desde ahí solo el admin lo
///     saca con el desinstalador normal (que requiere admin).
///   - "Quitar"    -> lanza el desinstalador silencioso de Inno Setup, que revierte
///     WFP/NRPT (sus UninstallRun) y borra todo.
///
/// Fail-closed: mientras no haya decisión, el filtro SIGUE activo. Nada se borra
/// "solo", salvo que EndAction=AutoRemove (prueba descartable, p. ej. 10 min en VM),
/// en cuyo caso el Worker llama a CheckAutoRemove() y al vencer desinstala sin preguntar.
/// </summary>
public sealed class TrialManager
{
    internal interface ITrialProcess : IDisposable
    {
        int ExitCode { get; }
        Task WaitForExitAsync(CancellationToken ct = default);
    }

    private sealed class SystemTrialProcess : ITrialProcess
    {
        private readonly Process _process;
        public SystemTrialProcess(Process process) => _process = process;
        public int ExitCode => _process.ExitCode;
        public Task WaitForExitAsync(CancellationToken ct = default) => _process.WaitForExitAsync(ct);
        public void Dispose() => _process.Dispose();
    }

    private readonly ILogger<TrialManager> _logger;
    private readonly string _trialPath;
    private readonly object _lock = new();
    private TrialConfig _config;
    private DateTime _lastLoadedMtime = DateTime.MinValue;
    private bool _removalLaunched;

    private Func<DateTimeOffset> _utcNowProvider = () => DateTimeOffset.UtcNow;
    private bool _hasCustomClock;
    private DateTimeOffset _serviceStartUtc;
    private long _serviceStartTicks;

    internal Func<DateTimeOffset> UtcNowProvider
    {
        get => _utcNowProvider;
        set
        {
            _utcNowProvider = value ?? (() => DateTimeOffset.UtcNow);
            _hasCustomClock = value != null;
        }
    }

    internal Func<long>? MonotonicTicksProvider { get; set; }
    internal Func<string?>? UninstallerPathProvider { get; set; }
    internal Func<ProcessStartInfo, ITrialProcess?>? ProcessStarterOverride { get; set; }
    internal Task? MonitorTask { get; private set; }

    public TrialManager(ILogger<TrialManager> logger, string? customPath = null)
    {
        _logger = logger;
        _serviceStartUtc = DateTimeOffset.UtcNow;
        _serviceStartTicks = Environment.TickCount64;

        if (!string.IsNullOrEmpty(customPath))
        {
            _trialPath = customPath;
        }
        else
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            _trialPath = Path.Combine(programData, "LockSuite", "config", "trial.json");
        }
        _config = Load();
    }

    internal void ResetClockAnchorForTests(DateTimeOffset startUtc, long startTicks)
    {
        lock (_lock)
        {
            _serviceStartUtc = startUtc;
            _serviceStartTicks = startTicks;
        }
    }

    private DateTimeOffset GetNowForAutoRemove()
    {
        var wallNow = _utcNowProvider();
        if (_hasCustomClock && MonotonicTicksProvider == null)
        {
            return wallNow;
        }

        long nowTicks = MonotonicTicksProvider?.Invoke() ?? Environment.TickCount64;
        TimeSpan monoElapsed = TimeSpan.FromMilliseconds(Math.Max(0, nowTicks - _serviceStartTicks));
        TimeSpan wallElapsed = wallNow - _serviceStartUtc;

        // Protección ante saltos bruscos del reloj hacia adelante (ej. sincronización NTP tras arranque con reloj retrasado).
        if (wallElapsed > monoElapsed + TimeSpan.FromMinutes(5))
        {
            _logger.LogWarning(
                "Salto de reloj hacia adelante detectado en AutoRemove (wall={WallMin:F1}m vs mono={MonoMin:F1}m); usando tiempo monotónico.",
                wallElapsed.TotalMinutes, monoElapsed.TotalMinutes);
            return _serviceStartUtc + monoElapsed;
        }

        return wallNow;
    }

    private void ReloadIfChanged()
    {
        try
        {
            if (!File.Exists(_trialPath))
            {
                if (_config.Enabled || !string.Equals(_config.Decided, "none", StringComparison.OrdinalIgnoreCase))
                {
                    _config = new TrialConfig();
                    _lastLoadedMtime = DateTime.MinValue;
                    _removalLaunched = false;
                }
                return;
            }
            var mtime = File.GetLastWriteTimeUtc(_trialPath);
            if (mtime > _lastLoadedMtime)
            {
                _config = Load();
            }
        }
        catch { /* best-effort */ }
    }

    public TrialStatusDto GetStatus()
    {
        lock (_lock)
        {
            ReloadIfChanged();
            var now = _utcNowProvider();
            return new TrialStatusDto
            {
                Enabled = _config.Enabled,
                State = _config.GetState(now).ToString(),
                RemainingSeconds = _config.RemainingSeconds(now),
                DurationMinutes = _config.DurationMinutes,
                EndUtc = _config.EndUtc,
                EndAction = _config.EndAction.ToString(),
                RequireTutorToRemove = _config.RequireTutorToRemove
            };
        }
    }

    /// <summary>Lee (sin lock de escritura) si quitar requiere contraseña del tutor.</summary>
    public bool RequiresTutorToRemove
    {
        get { lock (_lock) { ReloadIfChanged(); return _config.Enabled && _config.RequireTutorToRemove; } }
    }

    public void StartTrial(int durationMinutes, TrialEndAction endAction, bool requireTutorToRemove, DateTimeOffset? startUtc = null)
    {
        durationMinutes = Math.Clamp(durationMinutes, 1, 525_600);
        lock (_lock)
        {
            _config = TrialConfig.StartNow(durationMinutes, endAction, requireTutorToRemove, startUtc ?? _utcNowProvider());
            _removalLaunched = false;
            Save(_config);
        }
        _logger.LogInformation("Modo de prueba iniciado: {Min} min, acción al terminar={Action}, pedir tutor para quitar={Tutor}.",
            durationMinutes, endAction, requireTutorToRemove);
    }

    /// <summary>Decisión del usuario al terminar la prueba. keep=true conserva; keep=false quita todo.</summary>
    public bool Decide(bool keep, bool isAuthorized = false)
        => Decide(keep, isAuthorized, out _);

    public bool Decide(bool keep, bool isAuthorized, out string? errorMessage)
    {
        errorMessage = null;
        lock (_lock)
        {
            ReloadIfChanged();
            if (!_config.Enabled)
            {
                errorMessage = "No hay un período de prueba activo.";
                return false;
            }

            var now = _utcNowProvider();
            var state = _config.GetState(now);

            if (keep)
            {
                if (state == TrialState.Removing)
                {
                    errorMessage = "Ya hay una desinstalación en curso.";
                    _logger.LogWarning("Intento de conservar LockSuite rechazado porque la desinstalación ya está en curso.");
                    return false;
                }

                _config.Decided = "kept";
                _config.Enabled = false; // instalación permanente normal
                Save(_config);
                _logger.LogInformation("Prueba: el usuario eligió CONSERVAR LockSuite. Instalación permanente.");
                return true;
            }

            if (state == TrialState.Removing && _removalLaunched)
            {
                errorMessage = "La desinstalación ya está en curso.";
                return false;
            }

            if (state != TrialState.AwaitingDecision && state != TrialState.Removing && !isAuthorized)
            {
                errorMessage = "No se puede quitar LockSuite antes de que venza el período de prueba a menos que se cuente con autorización del tutor.";
                _logger.LogWarning("Intento de quitar LockSuite por decisión de prueba antes de que la prueba haya vencido sin autorización. Rechazado.");
                return false;
            }

            _config.Decided = "removed";
            Save(_config);
            _logger.LogInformation("Prueba: el usuario eligió QUITAR LockSuite. Lanzando desinstalación.");
            if (!LaunchUninstall())
            {
                errorMessage = "No se pudo iniciar el desinstalador de LockSuite.";
                return false;
            }
            return true;
        }
    }

    /// <summary>Llamado periódicamente por el Worker. Si EndAction=AutoRemove y venció, desinstala sin preguntar.</summary>
    public void CheckAutoRemove()
    {
        lock (_lock)
        {
            ReloadIfChanged();
            if (!_config.Enabled) return;
            if (_config.EndAction != TrialEndAction.AutoRemove) return;
            var now = GetNowForAutoRemove();
            if (_config.IsExpired(now) && !string.Equals(_config.Decided, "removed", StringComparison.OrdinalIgnoreCase))
            {
                _config.Decided = "removed";
                Save(_config);
                _logger.LogInformation("Prueba descartable vencida (AutoRemove): desinstalando automáticamente.");
                LaunchUninstall();
            }
        }
    }

    private bool LaunchUninstall()
    {
        if (_removalLaunched) return true;
        _removalLaunched = true;

        string? uninstaller = UninstallerPathProvider != null
            ? UninstallerPathProvider()
            : FindUninstaller();
        if (string.IsNullOrEmpty(uninstaller))
        {
            _logger.LogWarning("No se encontró el desinstalador (unins000.exe). ¿Ejecución no instalada? Se revierte estado.");
            _config.Decided = "none";
            Save(_config);
            _removalLaunched = false;
            return false;
        }

        ITrialProcess? proc = null;
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = uninstaller,
                Arguments = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART",
                UseShellExecute = false
            };

            if (ProcessStarterOverride != null)
            {
                proc = ProcessStarterOverride(psi);
            }
            else
            {
                var p = Process.Start(psi);
                if (p != null) proc = new SystemTrialProcess(p);
            }

            if (proc == null)
            {
                _logger.LogError("Process.Start devolvió null al lanzar el desinstalador: {Path}", uninstaller);
                _config.Decided = "none";
                Save(_config);
                _removalLaunched = false;
                return false;
            }

            _logger.LogInformation("Desinstalador lanzado: {Path}", uninstaller);
            var ownedProc = proc;
            proc = null;
            MonitorTask = Task.Run(() => MonitorUninstallerAsync(ownedProc));
            return true;
        }
        catch (Exception ex)
        {
            try { proc?.Dispose(); } catch { }
            _logger.LogError(ex, "Fallo al lanzar el desinstalador de LockSuite.");
            _config.Decided = "none";
            Save(_config);
            _removalLaunched = false; // permitir reintento
            return false;
        }
    }

    private async Task MonitorUninstallerAsync(ITrialProcess proc)
    {
        try
        {
            using (proc)
            {
                await proc.WaitForExitAsync().ConfigureAwait(false);
                if (proc.ExitCode != 0)
                {
                    _logger.LogError("El desinstalador de LockSuite salió con código {Code}. Se revierte decisión para permitir reintento.", proc.ExitCode);
                    lock (_lock)
                    {
                        if (string.Equals(_config.Decided, "removed", StringComparison.OrdinalIgnoreCase))
                        {
                            _config.Decided = "none";
                            Save(_config);
                        }
                        _removalLaunched = false;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error monitoreando el proceso desinstalador.");
            lock (_lock)
            {
                if (string.Equals(_config.Decided, "removed", StringComparison.OrdinalIgnoreCase))
                {
                    _config.Decided = "none";
                    Save(_config);
                }
                _removalLaunched = false;
            }
        }
    }

    /// <summary>Busca el desinstalador de Inno Setup. El servicio corre desde {app}\service\;
    /// Inno deja unins000.exe (o unins001..009 tras upgrades) en {app}\.</summary>
    internal static string? FindUninstaller(string? baseDirectoryOverride = null)
    {
        try
        {
            string serviceDir = string.IsNullOrEmpty(baseDirectoryOverride)
                ? AppContext.BaseDirectory            // ...\LockSuite\service\
                : baseDirectoryOverride;
            string appDir = Path.GetFullPath(Path.Combine(serviceDir, ".."));

            string? bestPath = null;
            DateTime bestWrite = DateTime.MinValue;
            for (int i = 9; i >= 0; i--)
            {
                string candidate = Path.Combine(appDir, $"unins{i:D3}.exe");
                if (!File.Exists(candidate)) continue;
                DateTime mtime = File.GetLastWriteTimeUtc(candidate);
                if (bestPath == null || mtime > bestWrite)
                {
                    bestPath = candidate;
                    bestWrite = mtime;
                }
            }
            return bestPath;
        }
        catch { /* best-effort */ }
        return null;
    }

    private TrialConfig Load()
    {
        try
        {
            if (File.Exists(_trialPath))
            {
                _lastLoadedMtime = File.GetLastWriteTimeUtc(_trialPath);
                return TrialConfig.FromJson(File.ReadAllText(_trialPath));
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudo leer trial.json; se asume sin prueba.");
        }
        return new TrialConfig();
    }

    private void Save(TrialConfig cfg)
    {
        try
        {
            string? dir = Path.GetDirectoryName(_trialPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            string tmp = _trialPath + ".tmp";
            File.WriteAllText(tmp, cfg.ToJson());
            File.Move(tmp, _trialPath, overwrite: true);
            _lastLoadedMtime = File.GetLastWriteTimeUtc(_trialPath);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "No se pudo guardar trial.json.");
        }
    }
}
