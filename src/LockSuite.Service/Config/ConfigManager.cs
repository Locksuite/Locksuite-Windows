using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using LockSuite.Core;
using Microsoft.Extensions.Logging;

namespace LockSuite.Service.Config;

/// <summary>
/// Administra la carga y guardado de WhitelistConfig en disco.
/// Ruta: %ProgramData%\LockSuite\config\whitelist.json
///
/// Rendimiento y concurrencia:
///   - El resolutor DNS consulta IsAllowed() en el camino caliente, por consulta.
///     Para no recalcular LINQ (flatten+distinct) ni tomar el lock en cada consulta,
///     se mantiene un snapshot inmutable (_snapshot) con los patrones permitidos y los de
///     bloqueo, que se reemplaza atomicamente cuando cambia la config. Los lectores (DNS)
///     lo leen sin lock.
///   - Todas las mutaciones y la serializacion toman _lock, por lo que nunca se serializa
///     una lista que otra hebra esta mutando.
///
/// Paquetes de fabrica (sesion 9):
///   - Al cargar (y al guardar por IPC) se ejecuta PresetSync: migra los paquetes viejos
///     ("Google (Gmail, Chat, Drive, Fotos)" -> un paquete por servicio, etc.), agrega el
///     "Bloqueo fijo" y actualiza los dominios de cada preset.
///   - Los paquetes con Blocks=true bloquean con prioridad sobre la lista blanca.
///   - Quitar un dominio de un paquete de fabrica lo anota en "excluded" para que la
///     sincronizacion no lo vuelva a agregar; agregarlo de nuevo lo restituye.
/// </summary>
public sealed class ConfigManager
{
    private readonly string _configPath;
    private readonly string _backupTextPath;
    private readonly ILogger<ConfigManager> _logger;
    private readonly object _lock = new();
    private readonly object _mutationLock = new();
    private WhitelistConfig _currentConfig;

    /// <summary>Patrones activos (permitidos y de bloqueo). Inmutable: se reemplaza entero en cada cambio.</summary>
    private sealed class PatternSnapshot
    {
        public static readonly PatternSnapshot Empty = new(Array.Empty<string>(), Array.Empty<string>());

        public PatternSnapshot(string[] allow, string[] block)
        {
            Allow = allow;
            Block = block;
        }

        public string[] Allow { get; }
        public string[] Block { get; }
    }

    private volatile PatternSnapshot _snapshot = PatternSnapshot.Empty;

    public event Action<WhitelistConfig>? ConfigChanged;
    public event Action<WhitelistConfig, bool>? ConfigChangedDetailed;

    private void NotifyConfigChanged(WhitelistConfig cfg, bool revokeDynamicIps)
    {
        ConfigChangedDetailed?.Invoke(cfg, revokeDynamicIps);
        ConfigChanged?.Invoke(cfg);
    }

    public ConfigManager(ILogger<ConfigManager> logger, string? customPath = null)
    {
        _logger = logger;

        if (!string.IsNullOrEmpty(customPath))
        {
            _configPath = customPath;
        }
        else
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string baseDir = Path.Combine(programData, "LockSuite", "config");
            _configPath = Path.Combine(baseDir, "whitelist.json");
        }

        string cfgDir = Path.GetDirectoryName(_configPath) ?? "";
        string cfgFileName = Path.GetFileName(_configPath);
        _backupTextPath = string.Equals(cfgFileName, "whitelist.json", StringComparison.OrdinalIgnoreCase)
            ? Path.Combine(cfgDir, "dominios-backup.txt")
            : _configPath + ".backup.txt";

        _currentConfig = LoadOrCreateDefault();
        RebuildPatternSnapshot();
    }

    public string BackupTextPath => _backupTextPath;

    public WhitelistConfig CurrentConfig
    {
        get
        {
            lock (_lock)
            {
                return _currentConfig;
            }
        }
    }

    /// <summary>
    /// Devuelve una copia profunda y aislada de la configuración actual para diagnóstico/reportes
    /// sin exponer las listas internas a carreras con mutaciones concurrentes.
    /// </summary>
    public WhitelistConfig GetDiagnosticsSnapshot()
    {
        lock (_lock)
        {
            return CloneConfig(_currentConfig);
        }
    }

    private static WhitelistConfig CloneConfig(WhitelistConfig? src)
    {
        if (src == null) return new WhitelistConfig();

        var clone = new WhitelistConfig
        {
            Version = src.Version,
            FailClosed = src.FailClosed,
            LearningMode = src.LearningMode,
            AllowLocalNetwork = src.AllowLocalNetwork,
            SniInspectionEnabled = src.SniInspectionEnabled,
            EnabledExtensions = src.EnabledExtensions != null
                ? new System.Collections.Generic.List<string>(src.EnabledExtensions)
                : null,
            Packs = new System.Collections.Generic.List<DomainPack>(src.Packs?.Count ?? 0)
        };

        if (src.Packs != null)
        {
            foreach (var p in src.Packs)
            {
                if (p == null) continue;
                clone.Packs.Add(new DomainPack
                {
                    Id = p.Id,
                    Name = p.Name ?? "",
                    Enabled = p.Enabled,
                    BuiltIn = p.BuiltIn,
                    Blocks = p.Blocks,
                    Domains = p.Domains != null ? new System.Collections.Generic.List<string>(p.Domains) : new(),
                    Excluded = p.Excluded != null ? new System.Collections.Generic.List<string>(p.Excluded) : new()
                });
            }
        }

        return clone;
    }

    private WhitelistConfig CloneCurrentConfig()
    {
        lock (_lock)
        {
            return CloneConfig(_currentConfig);
        }
    }

    private void CommitCandidateNoNotify(WhitelistConfig candidate)
    {
        lock (_lock)
        {
            _currentConfig = candidate;
            RebuildPatternSnapshot();
        }
    }

    /// <summary>
    /// Lectura del hot path: sin lock, sobre el snapshot inmutable.
    /// Permitido = coincide con la lista blanca y NO con un paquete de bloqueo activo.
    /// </summary>
    public bool IsAllowed(string? host)
    {
        var s = _snapshot;
        return DomainMatcher.IsAllowed(s.Allow, host, s.Block);
    }

    /// <summary>True si el host cae en un paquete de bloqueo activo (p. ej. el buscador de Google).</summary>
    public bool IsHardBlocked(string? host)
    {
        return DomainMatcher.MatchesAny(_snapshot.Block, host);
    }

    /// <summary>Cantidad de patrones permitidos activos (desde el snapshot, sin recalcular).</summary>
    public int ActivePatternCount => _snapshot.Allow.Length;

    /// <summary>Cantidad de patrones de bloqueo activos.</summary>
    public int ActiveBlockPatternCount => _snapshot.Block.Length;

    /// <summary>Estado actual del modo aprendizaje.</summary>
    public bool LearningMode
    {
        get { lock (_lock) { return _currentConfig.LearningMode; } }
    }

    /// <summary>Serializa la config de forma consistente (bajo lock).</summary>
    public string GetConfigJson()
    {
        lock (_lock)
        {
            return _currentConfig.ToJson();
        }
    }

    public void UpdateConfig(WhitelistConfig newConfig)
    {
        WhitelistConfig notifySnapshot;
        lock (_mutationLock)
        {
            var candidate = CloneConfig(newConfig);

            // Sanitiza patrones en cualquier paquete que no sea un preset reconocido del catalogo
            // (evita que un cliente IPC inyecte BuiltIn = true con Id = null o Id desconocido).
            foreach (var pack in candidate.Packs)
            {
                if (pack.Id is null || Presets.Find(pack.Id) is null)
                {
                    pack.Domains.RemoveAll(d => !DomainMatcher.IsValidPattern(d));
                }
            }
            // Los paquetes de fabrica siempre quedan integros (incluido el bloqueo fijo).
            PresetSync.Apply(candidate);
            // Segunda pasada tras PresetSync por si se migraron extras de paquetes built-in a Personalizados.
            foreach (var pack in candidate.Packs)
            {
                if (pack.Id is null || Presets.Find(pack.Id) is null)
                {
                    pack.Domains.RemoveAll(d => !DomainMatcher.IsValidPattern(d));
                }
            }

            SaveToDisk(candidate);
            CommitCandidateNoNotify(candidate);
            notifySnapshot = CloneConfig(candidate);

            _logger.LogInformation("Configuracion de lista blanca actualizada. Patrones activos: {Count}, bloqueos: {Blocks}",
                ActivePatternCount, ActiveBlockPatternCount);

            NotifyConfigChanged(notifySnapshot, revokeDynamicIps: true);
        }
    }

    public void TogglePack(string packName, bool enabled)
    {
        lock (_mutationLock)
        {
            var candidate = CloneCurrentConfig();
            var pack = candidate.Packs.Find(p => string.Equals(p.Name, packName, StringComparison.OrdinalIgnoreCase));
            if (pack is null) return;

            pack.Enabled = enabled;
            SaveToDisk(candidate);
            CommitCandidateNoNotify(candidate);
            _logger.LogInformation("Paquete '{Pack}' {Status}", packName, enabled ? "activado" : "desactivado");
            NotifyConfigChanged(CloneConfig(candidate), revokeDynamicIps: !enabled);
        }
    }

    /// <summary>Activa o desactiva el registro de dominios bloqueados (modo aprendizaje).</summary>
    public void SetLearningMode(bool enabled)
    {
        lock (_mutationLock)
        {
            var candidate = CloneCurrentConfig();
            candidate.LearningMode = enabled;
            SaveToDisk(candidate);
            CommitCandidateNoNotify(candidate);
            _logger.LogInformation("Modo aprendizaje {Status}", enabled ? "activado" : "desactivado");
            NotifyConfigChanged(CloneConfig(candidate), revokeDynamicIps: false);
        }
    }

    /// <summary>Estado actual del permiso de red local (direcciones privadas).</summary>
    public bool AllowLocalNetwork
    {
        get { lock (_lock) { return _currentConfig.AllowLocalNetwork; } }
    }

    /// <summary>Permite o bloquea la red local (impresoras, router, NAS). Internet sigue filtrado igual.</summary>
    public void SetAllowLocalNetwork(bool enabled)
    {
        lock (_mutationLock)
        {
            var candidate = CloneCurrentConfig();
            candidate.AllowLocalNetwork = enabled;
            SaveToDisk(candidate);
            CommitCandidateNoNotify(candidate);
            _logger.LogInformation("Permiso de red local {Status}", enabled ? "activado" : "desactivado");
            NotifyConfigChanged(CloneConfig(candidate), revokeDynamicIps: false);
        }
    }

    /// <summary>Estado actual de la inspección SNI TLS.</summary>
    public bool SniInspectionEnabled
    {
        get { lock (_lock) { return _currentConfig.SniInspectionEnabled; } }
    }

    /// <summary>Activa o desactiva la inspección SNI TLS.</summary>
    public void SetSniInspectionEnabled(bool enabled)
    {
        lock (_mutationLock)
        {
            var candidate = CloneCurrentConfig();
            candidate.SniInspectionEnabled = enabled;
            SaveToDisk(candidate);
            CommitCandidateNoNotify(candidate);
            _logger.LogInformation("Inspección SNI {Status}", enabled ? "activada" : "desactivada");
            NotifyConfigChanged(CloneConfig(candidate), revokeDynamicIps: false);
        }
    }

    /// <summary>Devuelve los IDs canonicos de extensiones aprobadas actualmente habilitadas.</summary>
    public System.Collections.Generic.IReadOnlyList<string> GetEnabledExtensions()
    {
        lock (_lock)
        {
            return ExtensionsCatalog.NormalizeEnabledIds(
                _currentConfig.EnabledExtensions ?? ExtensionsCatalog.DefaultEnabledIds());
        }
    }

    /// <summary>
    /// Habilita o deshabilita una extension curada del catalogo de LockSuite.
    /// Solo acepta IDs presentes en <see cref="ExtensionsCatalog"/>.
    /// </summary>
    public bool SetExtensionEnabled(string extensionId, bool enabled, out string? errorMessage)
    {
        errorMessage = null;
        var def = ExtensionsCatalog.Find(extensionId);
        if (def is null)
        {
            errorMessage = $"Extensión desconocida: '{extensionId}'.";
            return false;
        }

        lock (_mutationLock)
        {
            var candidate = CloneCurrentConfig();
            var list = ExtensionsCatalog.NormalizeEnabledIds(
                candidate.EnabledExtensions ?? ExtensionsCatalog.DefaultEnabledIds());

            bool alreadyEnabled = list.Exists(id => string.Equals(id, def.Id, StringComparison.OrdinalIgnoreCase));
            if (enabled && !alreadyEnabled)
            {
                list.Add(def.Id);
            }
            else if (!enabled && alreadyEnabled)
            {
                list.RemoveAll(id => string.Equals(id, def.Id, StringComparison.OrdinalIgnoreCase));
            }

            candidate.EnabledExtensions = ExtensionsCatalog.NormalizeEnabledIds(list);
            try
            {
                SaveToDisk(candidate);
            }
            catch (Exception ex)
            {
                errorMessage = $"No se pudo guardar la configuración en disco: {ex.Message}";
                _logger.LogError(ex, "Fallo al guardar SetExtensionEnabled('{Id}') en disco.", def.Id);
                return false;
            }

            CommitCandidateNoNotify(candidate);
            _logger.LogInformation("Extensión '{Id}' {Status}", def.Id, enabled ? "habilitada" : "deshabilitada");
            NotifyConfigChanged(CloneConfig(candidate), revokeDynamicIps: false);
            return true;
        }
    }

    /// <summary>
    /// Agrega un dominio a un paquete (por defecto "Personalizados").
    ///   - Si el dominio es de un paquete de fabrica permitidor ACTIVO y el tutor lo habia quitado, se restituye ahi.
    ///   - Si solo estaba excluido en paquetes de fabrica desactivados, se agrega a "Personalizados" activo.
    ///   - Los paquetes de fabrica no reciben dominios nuevos: van a "Personalizados"
    ///     (si no, la sincronizacion de presets los moveria igual).
    ///   - Nunca se agrega ni restituye en un paquete de bloqueo (eso convertiria un bloqueo en permiso o viceversa).
    /// </summary>
    public bool AddDomain(string domain, string? targetPackName = null)
        => AddDomain(domain, targetPackName, out _);

    public bool AddDomain(string domain, string? targetPackName, out string? errorMessage)
    {
        errorMessage = null;
        domain = DomainMatcher.Normalize(domain);
        if (!DomainMatcher.IsValidPattern(domain))
        {
            errorMessage = $"El patrón '{domain}' es inválido o demasiado amplio (no se permiten TLDs sueltos, sufijos públicos ni IPs).";
            _logger.LogWarning("Dominio rechazado por patron invalido o peligroso: '{Domain}'", domain);
            return false;
        }

        lock (_mutationLock)
        {
            var candidate = CloneCurrentConfig();
            string addedTo;
            bool changed = false;

            // 1) ¿Es un dominio de fabrica de paquetes permitidores ACTIVOS que el tutor habia quitado?
            var restorePacks = candidate.Packs.FindAll(p => p.BuiltIn && !p.Blocks && p.Enabled &&
                p.Excluded.Exists(d => string.Equals(DomainMatcher.Normalize(d), domain, StringComparison.OrdinalIgnoreCase)));
            if (restorePacks.Count > 0)
            {
                foreach (var restorePack in restorePacks)
                {
                    restorePack.Excluded.RemoveAll(d => string.Equals(DomainMatcher.Normalize(d), domain, StringComparison.OrdinalIgnoreCase));
                }
                PresetSync.Apply(candidate);
                addedTo = string.Join(", ", restorePacks.Select(p => p.Name));
                changed = true;
            }
            else
            {
                string packName = string.IsNullOrWhiteSpace(targetPackName) ? Presets.CustomPackName : targetPackName.Trim();
                // Priorizar paquetes personalizados (!BuiltIn && !Blocks) al resolver por nombre.
                var pack = candidate.Packs.Find(p => !p.BuiltIn && !p.Blocks &&
                    string.Equals(p.Name, packName, StringComparison.OrdinalIgnoreCase));

                if (pack is null)
                {
                    var anyMatch = candidate.Packs.Find(p => string.Equals(p.Name, packName, StringComparison.OrdinalIgnoreCase));
                    if (anyMatch is not null && anyMatch.Blocks)
                    {
                        errorMessage = "No se puede agregar a un paquete de bloqueo.";
                        _logger.LogWarning("No se agrega '{Domain}' al paquete de bloqueo '{Pack}'", domain, anyMatch.Name);
                        return false;
                    }

                    if (anyMatch is not null && anyMatch.BuiltIn)
                    {
                        packName = Presets.CustomPackName;
                        pack = candidate.Packs.Find(p => !p.BuiltIn && !p.Blocks &&
                            string.Equals(p.Name, packName, StringComparison.OrdinalIgnoreCase));
                    }
                }

                if (pack is null)
                {
                    pack = new DomainPack
                    {
                        Name = packName,
                        BuiltIn = false,
                        Blocks = false,
                        Enabled = true,
                        Domains = new()
                    };
                    candidate.Packs.Add(pack);
                    changed = true;
                }
                else if (!pack.Enabled)
                {
                    pack.Enabled = true;
                    changed = true;
                }

                if (!pack.Domains.Exists(d => string.Equals(DomainMatcher.Normalize(d), domain, StringComparison.OrdinalIgnoreCase)))
                {
                    pack.Domains.Add(domain);
                    changed = true;
                }
                addedTo = pack.Name;
            }

            if (changed)
            {
                try
                {
                    SaveToDisk(candidate);
                }
                catch (Exception ex)
                {
                    errorMessage = $"No se pudo guardar la configuración en disco: {ex.Message}";
                    _logger.LogError(ex, "Fallo al guardar AddDomain('{Domain}') en disco; se descarta mutación.", domain);
                    return false;
                }

                CommitCandidateNoNotify(candidate);
                _logger.LogInformation("Dominio '{Domain}' agregado al paquete '{Pack}'", domain, addedTo);
                NotifyConfigChanged(CloneConfig(candidate), revokeDynamicIps: false);
            }
            return true;
        }
    }

    public bool AddBlockedDomain(string domain) => AddBlockedDomain(domain, out _);

    /// <summary>
    /// Agrega un dominio de forma atómica al paquete de bloqueos personalizados
    /// (<see cref="DomainBackupText.CustomBlockedPackName"/>, con <c>Blocks = true</c>).
    /// </summary>
    public bool AddBlockedDomain(string domain, out string? errorMessage)
    {
        errorMessage = null;
        domain = DomainMatcher.Normalize(domain);
        if (!DomainMatcher.IsValidPattern(domain))
        {
            errorMessage = $"El patrón '{domain}' es inválido o demasiado amplio (no se permiten TLDs sueltos, sufijos públicos ni IPs).";
            _logger.LogWarning("Dominio bloqueado rechazado por patron invalido: '{Domain}'", domain);
            return false;
        }

        lock (_mutationLock)
        {
            var candidate = CloneCurrentConfig();
            bool changed = false;

            var blockPack = candidate.Packs.Find(p => !p.BuiltIn && p.Blocks &&
                string.Equals(p.Name, DomainBackupText.CustomBlockedPackName, StringComparison.OrdinalIgnoreCase));

            if (blockPack is null)
            {
                blockPack = new DomainPack
                {
                    Name = DomainBackupText.CustomBlockedPackName,
                    BuiltIn = false,
                    Blocks = true,
                    Enabled = true,
                    Domains = new()
                };
                candidate.Packs.Add(blockPack);
                changed = true;
            }
            else if (!blockPack.Enabled)
            {
                blockPack.Enabled = true;
                changed = true;
            }

            if (!blockPack.Domains.Exists(d => string.Equals(DomainMatcher.Normalize(d), domain, StringComparison.OrdinalIgnoreCase)))
            {
                blockPack.Domains.Add(domain);
                changed = true;
            }

            if (changed)
            {
                try
                {
                    SaveToDisk(candidate);
                }
                catch (Exception ex)
                {
                    errorMessage = $"No se pudo guardar la configuración en disco: {ex.Message}";
                    _logger.LogError(ex, "Fallo al guardar AddBlockedDomain('{Domain}') en disco; se descarta mutación.", domain);
                    return false;
                }

                CommitCandidateNoNotify(candidate);
                _logger.LogInformation("Dominio '{Domain}' agregado a bloqueos personalizados '{Pack}'", domain, blockPack.Name);
                NotifyConfigChanged(CloneConfig(candidate), revokeDynamicIps: true);
            }
            return true;
        }
    }

    /// <summary>
    /// Quita un dominio de todos los paquetes donde aparezca. En los paquetes de fabrica
    /// queda anotado en "excluded" para que la sincronizacion de presets no lo vuelva a agregar.
    /// </summary>
    public bool RemoveDomain(string domain)
    {
        domain = DomainMatcher.Normalize(domain);
        if (string.IsNullOrWhiteSpace(domain)) return false;

        lock (_mutationLock)
        {
            var candidate = CloneCurrentConfig();
            bool removedAny = false;

            foreach (var pack in candidate.Packs)
            {
                int removed = pack.Domains.RemoveAll(d => string.Equals(DomainMatcher.Normalize(d), domain, StringComparison.OrdinalIgnoreCase));
                if (removed == 0) continue;
                removedAny = true;

                if (pack.BuiltIn && !pack.Excluded.Exists(d => string.Equals(DomainMatcher.Normalize(d), domain, StringComparison.OrdinalIgnoreCase)))
                {
                    pack.Excluded.Add(domain);
                }
            }

            if (!removedAny) return false;

            SaveToDisk(candidate);
            CommitCandidateNoNotify(candidate);
            _logger.LogInformation("Dominio '{Domain}' eliminado de la lista blanca", domain);
            NotifyConfigChanged(CloneConfig(candidate), revokeDynamicIps: true);
            return true;
        }
    }

    /// <summary>Recalcula el snapshot inmutable de patrones. Debe llamarse con _lock tomado.</summary>
    private void RebuildPatternSnapshot()
    {
        _snapshot = new PatternSnapshot(
            _currentConfig.ActivePatterns().ToArray(),
            _currentConfig.ActiveBlockPatterns().ToArray());
    }

    private WhitelistConfig LoadOrCreateDefault()
    {
        bool hadExistingConfig = File.Exists(_configPath);
        try
        {
            if (hadExistingConfig)
            {
                string json = File.ReadAllText(_configPath);
                if (string.IsNullOrWhiteSpace(json))
                {
                    throw new JsonException("El archivo de configuración está vacío.");
                }

                var loaded = JsonSerializer.Deserialize<WhitelistConfig>(json)
                    ?? throw new JsonException("El archivo de configuración deserializó en null.");

                // Migracion / actualizacion de paquetes de fabrica (idempotente).
                if (PresetSync.Apply(loaded))
                {
                    _logger.LogInformation("Paquetes de fabrica actualizados (migracion de presets). Se guarda la configuracion.");
                    try
                    {
                        SaveToDisk(loaded);
                    }
                    catch (Exception ex)
                    {
                        // Se sigue con la config migrada en memoria; se reintentara al proximo cambio.
                        _logger.LogWarning(ex, "No se pudo guardar la configuracion migrada en {Path}", _configPath);
                    }
                }

                _logger.LogInformation("Configuracion cargada desde {Path}. Patrones activos: {Count}, bloqueos: {Blocks}",
                    _configPath, loaded.ActivePatterns().Count, loaded.ActiveBlockPatterns().Count);
                return loaded;
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error al leer configuracion en {Path}. Intentando respaldo/valores predeterminados.", _configPath);
            if (hadExistingConfig)
            {
                PreserveCorruptConfigFile();
                var recovered = TryRecoverFromBackupText();
                if (recovered != null)
                {
                    return recovered;
                }
            }
        }

        var defaultConfig = Presets.DefaultConfig();
        try
        {
            SaveToDisk(defaultConfig);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudo guardar la configuracion inicial en {Path}", _configPath);
        }

        return defaultConfig;
    }

    private void PreserveCorruptConfigFile()
    {
        try
        {
            if (!File.Exists(_configPath)) return;
            string ts = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
            string corruptPath = $"{_configPath}.corrupt.{ts}";
            if (File.Exists(corruptPath))
            {
                corruptPath = $"{_configPath}.corrupt.{ts}.{DateTimeOffset.UtcNow:fff}";
            }
            File.Copy(_configPath, corruptPath, overwrite: true);
            _logger.LogWarning("Copia del archivo de configuración corrupto preservada en {Path}", corruptPath);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudo copiar el archivo de configuración corrupto en {Path}", _configPath);
        }
    }

    private WhitelistConfig? TryRecoverFromBackupText()
    {
        try
        {
            if (!File.Exists(_backupTextPath)) return null;
            string text = File.ReadAllText(_backupTextPath, Encoding.UTF8);
            var imported = DomainBackupText.Import(text);
            if (!imported.Success || imported.Config == null)
            {
                _logger.LogWarning("No se pudo recuperar desde respaldo de texto {Path}: {Err}", _backupTextPath, imported.ErrorMessage);
                return null;
            }

            PresetSync.Apply(imported.Config);
            try
            {
                SaveToDisk(imported.Config);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "No se pudo guardar la configuración recuperada desde respaldo en {Path}", _configPath);
            }

            _logger.LogWarning("Configuración recuperada automáticamente desde {BackupPath} ({Allow} permitidos, {Block} bloqueados).",
                _backupTextPath, imported.AppliedAllowPatternsCount, imported.AppliedBlockPatternsCount);
            return imported.Config;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error recuperando configuración desde {Path}", _backupTextPath);
            return null;
        }
    }

    private void SaveToDisk(WhitelistConfig config)
    {
        string? dir = Path.GetDirectoryName(_configPath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempFile = _configPath + ".tmp";
        string json = config.ToJson();
        WriteAllTextAtomicWriteThrough(tempFile, _configPath, json);

        SaveBackupTextBestEffort(config);
    }

    private static void WriteAllTextAtomicWriteThrough(string tempFile, string targetFile, string content)
    {
        byte[] bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content);
        using (var fs = new FileStream(
            tempFile,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 4096,
            FileOptions.WriteThrough))
        {
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
        File.Move(tempFile, targetFile, overwrite: true);
    }

    private void SaveBackupTextBestEffort(WhitelistConfig config)
    {
        try
        {
            string? backupDir = Path.GetDirectoryName(_backupTextPath);
            if (!string.IsNullOrEmpty(backupDir) && !Directory.Exists(backupDir))
            {
                Directory.CreateDirectory(backupDir);
            }
            string tempBackup = _backupTextPath + ".tmp";
            string text = DomainBackupText.Export(config);
            WriteAllTextAtomicWriteThrough(tempBackup, _backupTextPath, text);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "No se pudo actualizar el respaldo en texto en {Path}", _backupTextPath);
        }
    }
}
