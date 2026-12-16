using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using LockSuite.Core;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Learning;

/// <summary>
/// Mantiene y persiste los dominios bloqueados recientes para el "modo aprendizaje"
/// de la GUI, permitiendo que el tutor apruebe dominios con un solo clic.
///
/// Rendimiento: RecordBlocked se invoca por cada consulta bloqueada (puede ser una rafaga,
/// p.ej. una pagina con muchos trackers). Para no escribir el JSON a disco en cada evento,
/// se actualiza la lista en memoria al instante y se marca "sucio"; un temporizador vuelca a
/// disco a lo sumo cada pocos segundos, y tambien al vaciar o al apagar el servicio.
/// </summary>
public sealed class LearningManager : IDisposable
{
    private const int MaxEntries = 200;
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(5);

    private readonly string _logFilePath;
    private readonly ILogger<LearningManager> _logger;
    private readonly object _lock = new();
    private readonly List<BlockedDomainEvent> _events = new();
    private readonly Timer _flushTimer;
    private volatile bool _dirty;
    private int _disposed;

    public LearningManager(ILogger<LearningManager> logger, string? customLogPath = null)
    {
        _logger = logger;
        if (!string.IsNullOrEmpty(customLogPath))
        {
            _logFilePath = customLogPath;
        }
        else
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            _logFilePath = Path.Combine(programData, "LockSuite", "logs", "recent_blocked.json");
        }

        LoadFromDisk();
        _flushTimer = new Timer(_ => Flush(), null, FlushInterval, FlushInterval);
    }

    public void RecordBlocked(string domain, string? clientIp = null)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        domain = DomainMatcher.Normalize(domain);
        if (domain.Length == 0) return;

        lock (_lock)
        {
            if (Volatile.Read(ref _disposed) != 0) return;

            int idx = _events.FindIndex(e => string.Equals(e.Domain, domain, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
            {
                var existing = _events[idx];
                existing.Timestamp = DateTimeOffset.UtcNow;
                existing.Count++;
                if (!string.IsNullOrEmpty(clientIp)) existing.ClientIp = clientIp;

                // Mover a la cabeza para mantener orden MRU (la evicción siempre elimina el menos reciente).
                if (idx > 0)
                {
                    _events.RemoveAt(idx);
                    _events.Insert(0, existing);
                }
            }
            else
            {
                if (_events.Count >= MaxEntries)
                {
                    _events.RemoveAt(_events.Count - 1);
                }

                _events.Insert(0, new BlockedDomainEvent
                {
                    Domain = domain,
                    Timestamp = DateTimeOffset.UtcNow,
                    ClientIp = clientIp ?? "127.0.0.1",
                    Count = 1
                });
            }

            _dirty = true; // Se vuelca a disco en el proximo tick del temporizador.
        }
    }

    public IReadOnlyList<BlockedDomainEvent> GetRecent(int count = 100)
    {
        if (count <= 0) return Array.Empty<BlockedDomainEvent>();

        lock (_lock)
        {
            return _events
                .OrderByDescending(e => e.Timestamp)
                .Take(count)
                .Select(e => new BlockedDomainEvent
                {
                    Domain = e.Domain,
                    Timestamp = e.Timestamp,
                    ClientIp = e.ClientIp,
                    Count = e.Count
                })
                .ToList();
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _events.Clear();
            _dirty = !SaveToDiskNoLock();
        }
        _logger.LogInformation("Historial de dominios bloqueados vaciado");
    }

    /// <summary>Vuelca a disco si hay cambios pendientes. Idempotente y barato si no hay nada sucio.</summary>
    public void Flush()
    {
        lock (_lock)
        {
            if (!_dirty) return;
            if (SaveToDiskNoLock())
            {
                _dirty = false;
            }
        }
    }

    private void LoadFromDisk()
    {
        try
        {
            if (File.Exists(_logFilePath))
            {
                string json = File.ReadAllText(_logFilePath);
                var items = JsonSerializer.Deserialize<List<BlockedDomainEvent>>(json);
                if (items is not null)
                {
                    var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var normalizedItems = new List<BlockedDomainEvent>();

                    foreach (var item in items
                        .Where(i => i is not null && !string.IsNullOrWhiteSpace(i.Domain))
                        .OrderByDescending(i => i.Timestamp))
                    {
                        string norm = DomainMatcher.Normalize(item.Domain);
                        if (norm.Length == 0 || !seen.Add(norm)) continue;

                        normalizedItems.Add(new BlockedDomainEvent
                        {
                            Domain = norm,
                            Timestamp = item.Timestamp,
                            ClientIp = string.IsNullOrWhiteSpace(item.ClientIp) ? "127.0.0.1" : item.ClientIp,
                            Count = item.Count > 0 ? item.Count : 1
                        });

                        if (normalizedItems.Count >= MaxEntries) break;
                    }

                    _events.AddRange(normalizedItems);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudo leer el archivo de bloqueados recientes en {Path}", _logFilePath);
        }
    }

    private bool SaveToDiskNoLock()
    {
        try
        {
            string? dir = Path.GetDirectoryName(_logFilePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string json = JsonSerializer.Serialize(_events, new JsonSerializerOptions { WriteIndented = true });
            string temp = _logFilePath + ".tmp";
            File.WriteAllText(temp, json);
            File.Move(temp, _logFilePath, overwrite: true);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error al guardar bloqueados recientes en {Path}", _logFilePath);
            return false;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            using var timerDone = new ManualResetEvent(false);
            if (_flushTimer.Dispose(timerDone))
            {
                timerDone.WaitOne(TimeSpan.FromSeconds(2));
            }
        }
        catch { }

        try
        {
            Flush();
        }
        catch { }
    }
}
