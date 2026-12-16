using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using LockSuite.Core;
using LockSuite.Service.Trial;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class TrialManagerTests : IDisposable
{
    private sealed class StubTrialProcess : TrialManager.ITrialProcess
    {
        private readonly TaskCompletionSource<int> _tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int ExitCode { get; private set; }
        public void Complete(int exitCode)
        {
            ExitCode = exitCode;
            _tcs.TrySetResult(exitCode);
        }
        public async Task WaitForExitAsync(CancellationToken ct = default) => await _tcs.Task.WaitAsync(ct);
        public void Dispose() { }
    }

    private readonly string _tempDir;
    private readonly string _trialPath;

    public TrialManagerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "locksuite_trial_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _trialPath = Path.Combine(_tempDir, "trial.json");
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    private TrialManager NewManager() => new(NullLogger<TrialManager>.Instance, _trialPath);

    [Fact]
    public void StartTrial_PersistsAndReportsActive()
    {
        var tm = NewManager();
        tm.StartTrial(60, TrialEndAction.Prompt, false);
        var s = tm.GetStatus();
        Assert.True(s.Enabled);
        Assert.Equal("Active", s.State);
        Assert.Equal(60, s.DurationMinutes);
        Assert.True(File.Exists(_trialPath));
    }

    [Fact]
    public void Persisted_Trial_LoadsInNewInstance()
    {
        NewManager().StartTrial(120, TrialEndAction.AutoRemove, true);
        var tm2 = NewManager();
        var s = tm2.GetStatus();
        Assert.True(s.Enabled);
        Assert.Equal(120, s.DurationMinutes);
        Assert.Equal("AutoRemove", s.EndAction);
        Assert.True(s.RequireTutorToRemove);
    }

    [Fact]
    public void Decide_Keep_DisablesTrial_Permanent()
    {
        var tm = NewManager();
        tm.StartTrial(60, TrialEndAction.Prompt, false);
        Assert.True(tm.Decide(true));
        var s = tm.GetStatus();
        Assert.False(s.Enabled);        // instalacion permanente
        Assert.Equal("None", s.State);  // ya no cuenta como prueba
    }

    [Fact]
    public void Decide_Remove_WhenUninstallerMissing_RevertsDecidedAndReturnsFalse()
    {
        var tm = NewManager();
        tm.UninstallerPathProvider = () => null;
        tm.StartTrial(60, TrialEndAction.Prompt, false);

        bool res = tm.Decide(false, isAuthorized: true);
        Assert.False(res);
        Assert.Equal("Active", tm.GetStatus().State);

        var reloaded = NewManager();
        Assert.Equal("Active", reloaded.GetStatus().State);
    }

    [Fact]
    public async Task Decide_Remove_WithValidUninstaller_SetsRemovingState_AndRejectsKeepWhileRemoving()
    {
        var proc = new StubTrialProcess();
        var tm = NewManager();
        tm.UninstallerPathProvider = () => @"C:\fake\unins000.exe";
        tm.ProcessStarterOverride = _ => proc;

        tm.StartTrial(60, TrialEndAction.Prompt, false);
        bool res = tm.Decide(false, isAuthorized: true);

        Assert.True(res);
        Assert.Equal("Removing", tm.GetStatus().State);
        Assert.False(tm.Decide(true));

        proc.Complete(0);
        if (tm.MonitorTask != null) await tm.MonitorTask;
        Assert.Equal("Removing", tm.GetStatus().State);
    }

    [Fact]
    public async Task Decide_Remove_WhenUninstallerExitsNonZero_RevertsDecidedAndAllowsRetry()
    {
        var proc1 = new StubTrialProcess();
        var proc2 = new StubTrialProcess();
        int launchCount = 0;

        var tm = NewManager();
        tm.UninstallerPathProvider = () => @"C:\fake\unins000.exe";
        tm.ProcessStarterOverride = _ => ++launchCount == 1 ? proc1 : proc2;

        tm.StartTrial(60, TrialEndAction.Prompt, false);
        Assert.True(tm.Decide(false, isAuthorized: true));
        Assert.Equal("Removing", tm.GetStatus().State);

        proc1.Complete(1); // Error al desinstalar
        await tm.MonitorTask!;

        // Debe haber revertido a Active/AwaitingDecision para permitir reintento
        Assert.Equal("Active", tm.GetStatus().State);
        var reloaded = NewManager();
        Assert.Equal("Active", reloaded.GetStatus().State);

        // Reintento ahora debe lanzar proc2
        Assert.True(tm.Decide(false, isAuthorized: true));
        Assert.Equal(2, launchCount);
        proc2.Complete(0);
        await tm.MonitorTask!;
    }

    [Fact]
    public void Decide_Remove_WhenProcessStartReturnsNull_RevertsDecidedAndReturnsFalse()
    {
        var tm = NewManager();
        tm.UninstallerPathProvider = () => @"C:\fake\unins000.exe";
        tm.ProcessStarterOverride = _ => null;

        tm.StartTrial(60, TrialEndAction.Prompt, false);
        Assert.False(tm.Decide(false, isAuthorized: true));
        Assert.Equal("Active", tm.GetStatus().State);
    }

    [Fact]
    public void Decide_Remove_Unauthorized_BeforeExpiry_IsRejected()
    {
        var tm = NewManager();
        tm.StartTrial(60, TrialEndAction.Prompt, false);
        bool res = tm.Decide(false, isAuthorized: false);
        Assert.False(res);
        Assert.Equal("Active", tm.GetStatus().State);
    }

    [Fact]
    public void RequiresTutorToRemove_ReflectsConfig()
    {
        var tm = NewManager();
        tm.StartTrial(60, TrialEndAction.Prompt, true);
        Assert.True(tm.RequiresTutorToRemove);
    }

    [Fact]
    public void CheckAutoRemove_OnlyActsWhenExpiredAndAutoRemove()
    {
        // Prompt no auto-remueve aunque este activo.
        var tm = NewManager();
        tm.StartTrial(60, TrialEndAction.Prompt, false);
        tm.CheckAutoRemove();
        Assert.Equal("Active", tm.GetStatus().State);
    }

    [Fact]
    public void StartTrial_ClampsExtremeDuration_WithoutOverflowInEndUtc()
    {
        var tm = NewManager();
        var start = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

        tm.StartTrial(int.MaxValue, TrialEndAction.Prompt, false, start);
        var s = tm.GetStatus();

        Assert.Equal(525_600, s.DurationMinutes);
        Assert.Equal(start.AddMinutes(525_600), s.EndUtc);
        Assert.Equal("Active", s.State);
    }

    [Fact]
    public void ReloadIfChanged_ClearsStateWhenTrialFileDeleted()
    {
        var tm = NewManager();
        tm.StartTrial(60, TrialEndAction.Prompt, false);
        Assert.True(tm.GetStatus().Enabled);

        File.Delete(_trialPath);
        var status = tm.GetStatus();
        Assert.False(status.Enabled);
        Assert.Equal("None", status.State);
    }

    [Fact]
    public void FindUninstaller_PrefersHighestOrNewestUninsFile()
    {
        string appDir = Path.Combine(_tempDir, "app");
        string svcDir = Path.Combine(appDir, "service");
        Directory.CreateDirectory(svcDir);

        string u0 = Path.Combine(appDir, "unins000.exe");
        string u1 = Path.Combine(appDir, "unins001.exe");
        File.WriteAllText(u0, "old");
        File.WriteAllText(u1, "new");
        File.SetLastWriteTimeUtc(u0, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        File.SetLastWriteTimeUtc(u1, new DateTime(2026, 2, 1, 0, 0, 0, DateTimeKind.Utc));

        string? found = TrialManager.FindUninstaller(svcDir);
        Assert.Equal(u1, found);
    }

    [Fact]
    public void CheckAutoRemove_ForwardNtpClockJump_UsesMonotonicGuard()
    {
        DateTimeOffset wallNow = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        long monoTicks = 1_000;
        bool launched = false;

        var tm = NewManager();
        tm.ResetClockAnchorForTests(wallNow, monoTicks);
        tm.UtcNowProvider = () => wallNow;
        tm.MonotonicTicksProvider = () => monoTicks;
        tm.UninstallerPathProvider = () => @"C:\fake\unins000.exe";
        tm.ProcessStarterOverride = _ =>
        {
            launched = true;
            var p = new StubTrialProcess();
            p.Complete(0);
            return p;
        };

        tm.StartTrial(10, TrialEndAction.AutoRemove, false, wallNow);

        // Salto brusco NTP +2 horas mientras solo pasaron 30s reales en TickCount64
        wallNow = wallNow.AddHours(2);
        monoTicks += 30_000;
        tm.CheckAutoRemove();
        Assert.False(launched);

        // Cuando realmente pasan 11 minutos monotónicos -> ahí sí desinstala
        monoTicks += 11 * 60_000;
        tm.CheckAutoRemove();
        Assert.True(launched);
    }
}
