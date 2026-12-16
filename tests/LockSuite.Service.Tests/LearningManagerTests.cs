using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using LockSuite.Core;
using LockSuite.Service.Learning;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockSuite.Service.Tests;

public class LearningManagerTests : IDisposable
{
    private readonly string _tempLogFile;

    public LearningManagerTests()
    {
        _tempLogFile = Path.Combine(Path.GetTempPath(), "locksuite_log_" + Guid.NewGuid().ToString("N") + ".json");
    }

    public void Dispose()
    {
        if (File.Exists(_tempLogFile))
        {
            try { File.Delete(_tempLogFile); } catch { }
        }
    }

    [Fact]
    public void RecordBlocked_RecordsNewDomainAndIncrementsCount()
    {
        var manager = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile);

        manager.RecordBlocked("sitio-bloqueado.com", "192.168.1.50");
        manager.RecordBlocked("sitio-bloqueado.com", "192.168.1.50");

        var recent = manager.GetRecent();
        Assert.Single(recent);
        Assert.Equal("sitio-bloqueado.com", recent[0].Domain);
        Assert.Equal(2, recent[0].Count);
        Assert.Equal("192.168.1.50", recent[0].ClientIp);
    }

    [Fact]
    public void Clear_EmptiesRecentList()
    {
        var manager = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile);

        manager.RecordBlocked("uno.com");
        manager.RecordBlocked("dos.com");
        Assert.Equal(2, manager.GetRecent().Count);

        manager.Clear();
        Assert.Empty(manager.GetRecent());
    }

    [Fact]
    public void Flush_PersistsToDiskAndReloads()
    {
        using (var manager = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile))
        {
            manager.RecordBlocked("persistido.com");
            manager.Flush();
        }

        using var reload = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile);
        Assert.Contains(reload.GetRecent(), e => e.Domain == "persistido.com");
    }

    [Fact]
    public void RecordBlocked_EvictsLeastRecentlyUsed_WhenCapacityExceeded()
    {
        using var manager = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile);

        manager.RecordBlocked("primero.com");
        for (int i = 1; i <= 198; i++)
        {
            manager.RecordBlocked($"dom{i:D3}.com");
        }

        // Repetir el primero antes de superar los 200 para promoverlo a la cabeza (MRU)
        manager.RecordBlocked("primero.com");

        // Registrar 6 más (205 dominios distintos en total -> 5 evicciones)
        for (int i = 199; i <= 204; i++)
        {
            manager.RecordBlocked($"dom{i:D3}.com");
        }

        var recent = manager.GetRecent(200);
        Assert.Equal(200, recent.Count);
        Assert.Contains(recent, e => e.Domain == "primero.com" && e.Count == 2);
        Assert.DoesNotContain(recent, e => e.Domain == "dom001.com");
    }

    [Fact]
    public void GetRecent_ReturnsDefensiveClones()
    {
        using var manager = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile);
        manager.RecordBlocked("clonado.com", "10.0.0.5");

        var first = manager.GetRecent();
        Assert.Single(first);
        first[0].Domain = "mutado.com";
        first[0].Count = 999;

        var second = manager.GetRecent();
        Assert.Single(second);
        Assert.Equal("clonado.com", second[0].Domain);
        Assert.Equal(1, second[0].Count);
    }

    [Fact]
    public void RecordBlocked_NormalizesTrailingDotAndCase()
    {
        using var manager = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile);
        manager.RecordBlocked("  Example.COM. ");
        manager.RecordBlocked("example.com");

        var recent = manager.GetRecent();
        Assert.Single(recent);
        Assert.Equal("example.com", recent[0].Domain);
        Assert.Equal(2, recent[0].Count);
    }

    [Fact]
    public void LoadFromDisk_FiltersNullOrEmpty_DeduplicatesCaseInsensitive_AndOrdersDescending()
    {
        var tOld = new DateTimeOffset(2026, 1, 1, 10, 0, 0, TimeSpan.Zero);
        var tMid = new DateTimeOffset(2026, 1, 1, 11, 0, 0, TimeSpan.Zero);
        var tNew = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

        var raw = new List<BlockedDomainEvent?>
        {
            null,
            new BlockedDomainEvent { Domain = "   ", Timestamp = tNew },
            new BlockedDomainEvent { Domain = "DUP.COM.", Timestamp = tOld, Count = 1 },
            new BlockedDomainEvent { Domain = "otro.com", Timestamp = tMid, Count = 3 },
            new BlockedDomainEvent { Domain = "dup.com", Timestamp = tNew, Count = 5 }
        };
        File.WriteAllText(_tempLogFile, JsonSerializer.Serialize(raw));

        using var manager = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile);
        var recent = manager.GetRecent();

        Assert.Equal(2, recent.Count);
        Assert.Equal("dup.com", recent[0].Domain);
        Assert.Equal(5, recent[0].Count);
        Assert.Equal("otro.com", recent[1].Domain);
    }

    [Fact]
    public void Flush_WhenSaveFails_KeepsDirtyAndPersistsOnRetry()
    {
        string blockerDir = _tempLogFile + ".tmp";
        try
        {
            using var manager = new LearningManager(NullLogger<LearningManager>.Instance, _tempLogFile);
            manager.RecordBlocked("pendiente.com");

            // Bloquear temp file con un directorio para simular fallo de E/S en disco
            Directory.CreateDirectory(blockerDir);
            manager.Flush();
            Assert.False(File.Exists(_tempLogFile));

            // Quitar bloqueo y reintentar Flush -> debe persistir porque _dirty siguió true
            Directory.Delete(blockerDir);
            manager.Flush();
            Assert.True(File.Exists(_tempLogFile));
            Assert.Contains("pendiente.com", File.ReadAllText(_tempLogFile));
        }
        finally
        {
            try { if (Directory.Exists(blockerDir)) Directory.Delete(blockerDir, true); } catch { }
        }
    }
}
