using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace LockSuite.Core;

public sealed class DomainBackupImportResult
{
    public bool Success { get; init; }
    public WhitelistConfig? Config { get; init; }
    public bool IsFullBackup { get; init; }
    public int AppliedAllowPatternsCount { get; init; }
    public int AppliedBlockPatternsCount { get; init; }
    public int EnabledPacksCount { get; init; }
    public List<string> InvalidPatterns { get; init; } = new();
    public string? ErrorMessage { get; init; }
}

/// <summary>
/// Exporta e importa la lista completa de dominios permitidos y prohibidos en un archivo .txt
/// legible para copia de seguridad y restauración.
/// </summary>
public static class DomainBackupText
{
    private const string SectionOptions = "OPCIONES";
    private const string SectionActivePacks = "PAQUETES_PERMITIDOS_ACTIVOS";
    private const string SectionDisabledPacks = "PAQUETES_PERMITIDOS_DESACTIVADOS";
    private const string SectionBlockPacks = "PAQUETES_BLOQUEO";
    private const string SectionCustomAllowed = "DOMINIOS_PERMITIDOS_PERSONALIZADOS";
    private const string SectionExcluded = "DOMINIOS_EXCLUIDOS_DE_PAQUETES";
    private const string SectionProhibited = "DOMINIOS_PROHIBIDOS";
    private const string SectionAllAllowedSummary = "RESUMEN_TODOS_LOS_DOMINIOS_PERMITIDOS";

    // Secciones alternativas para listas simples escritas a mano
    private const string SimpleAllow = "PERMITIDOS";
    private const string SimpleBlock = "PROHIBIDOS";
    private const string SimpleBlockedAlt = "BLOQUEADOS";

    public const string CustomBlockedPackName = "Bloqueados personalizados";

    public static string Export(WhitelistConfig config, DateTimeOffset? timestamp = null)
    {
        if (config is null) throw new ArgumentNullException(nameof(config));

        var ts = timestamp ?? DateTimeOffset.Now;
        var packs = (config.Packs ?? new List<DomainPack>()).Where(p => p is not null).ToList();
        var sb = new StringBuilder();

        sb.AppendLine("# LockSuite Windows - Copia de seguridad de dominios (permitidos y prohibidos)");
        sb.AppendLine($"# Fecha: {ts:yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine("# Formato: 1");
        sb.AppendLine("#");
        sb.AppendLine("# Sintaxis de patrones:");
        sb.AppendLine("#   ejemplo.com      -> permite/bloquea ejemplo.com y todos sus subdominios");
        sb.AppendLine("#   =ejemplo.com     -> solo el host exacto ejemplo.com");
        sb.AppendLine("#   lh*.ejemplo.com  -> comodín dentro de la primera etiqueta");
        sb.AppendLine("#");
        sb.AppendLine("# Podés guardar este archivo como respaldo, editarlo o importarlo desde Configuración.");
        sb.AppendLine();

        sb.AppendLine($"[{SectionOptions}]");
        sb.AppendLine($"AllowLocalNetwork={ToBoolLiteral(config.AllowLocalNetwork)}");
        sb.AppendLine($"SniInspectionEnabled={ToBoolLiteral(config.SniInspectionEnabled)}");
        sb.AppendLine($"LearningMode={ToBoolLiteral(config.LearningMode)}");
        sb.AppendLine();

        var builtInAllow = packs.Where(p => p.BuiltIn && !p.Blocks).ToList();
        sb.AppendLine($"[{SectionActivePacks}]");
        sb.AppendLine("# Paquetes de fábrica habilitados:");
        foreach (var p in builtInAllow.Where(p => p.Enabled))
        {
            sb.AppendLine($"{p.Id ?? p.Name} | {p.Name}");
        }
        sb.AppendLine();

        sb.AppendLine($"[{SectionDisabledPacks}]");
        sb.AppendLine("# Paquetes de fábrica desactivados:");
        foreach (var p in builtInAllow.Where(p => !p.Enabled))
        {
            sb.AppendLine($"{p.Id ?? p.Name} | {p.Name}");
        }
        sb.AppendLine();

        sb.AppendLine($"[{SectionBlockPacks}]");
        sb.AppendLine("# Paquetes de bloqueo fijo:");
        foreach (var p in packs.Where(p => p.BuiltIn && p.Blocks))
        {
            sb.AppendLine($"{p.Id ?? p.Name} | {p.Name} | {(p.Enabled ? "ACTIVO" : "INACTIVO")}");
        }
        sb.AppendLine();

        sb.AppendLine($"[{SectionCustomAllowed}]");
        sb.AppendLine("# Dominios permitidos personalizados (agregados por el administrador):");
        foreach (var p in packs.Where(p => !p.BuiltIn && !p.Blocks))
        {
            string state = p.Enabled ? "ACTIVO" : "INACTIVO";
            foreach (var d in (p.Domains ?? new List<string>()).Where(x => !string.IsNullOrWhiteSpace(x)))
            {
                sb.AppendLine($"{p.Name} | {d.Trim()} | {state}");
            }
        }
        sb.AppendLine();

        sb.AppendLine($"[{SectionExcluded}]");
        sb.AppendLine("# Dominios de fábrica quitados manualmente de un paquete:");
        foreach (var p in packs.Where(p => p.BuiltIn))
        {
            foreach (var d in (p.Excluded ?? new List<string>()).Where(x => !string.IsNullOrWhiteSpace(x)))
            {
                sb.AppendLine($"{p.Id ?? p.Name} | {d.Trim()}");
            }
        }
        sb.AppendLine();

        sb.AppendLine($"[{SectionProhibited}]");
        sb.AppendLine("# Dominios PROHIBIDOS (bloqueo fijo kosher + bloqueos personalizados):");
        foreach (var p in packs.Where(p => p.Blocks))
        {
            sb.AppendLine($"# --- {p.Name} ({(p.Enabled ? "ACTIVO" : "INACTIVO")}) ---");
            foreach (var d in (p.Domains ?? new List<string>()).Where(x => !string.IsNullOrWhiteSpace(x)))
            {
                if (p.BuiltIn)
                {
                    sb.AppendLine(d.Trim());
                }
                else
                {
                    sb.AppendLine($"{p.Name} | {d.Trim()} | {(p.Enabled ? "ACTIVO" : "INACTIVO")}");
                }
            }
        }
        sb.AppendLine();

        sb.AppendLine($"[{SectionAllAllowedSummary}]");
        sb.AppendLine("# Inventario completo de todos los dominios PERMITIDOS actualmente:");
        foreach (var p in packs.Where(p => p.Enabled && !p.Blocks))
        {
            sb.AppendLine($"# --- {p.Name}{(p.Id != null ? $" ({p.Id})" : "")} ---");
            foreach (var d in (p.Domains ?? new List<string>()).Where(x => !string.IsNullOrWhiteSpace(x)))
            {
                sb.AppendLine(d.Trim());
            }
        }

        return sb.ToString();
    }

    public static DomainBackupImportResult Import(
        string content,
        WhitelistConfig? currentConfig = null,
        bool replaceCustomInSimpleMode = false)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return new DomainBackupImportResult
            {
                Success = false,
                ErrorMessage = "El archivo está vacío."
            };
        }

        var lines = content.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        bool hasStructuredSections = lines.Any(l =>
        {
            string t = l.Trim();
            return t.Equals($"[{SectionActivePacks}]", StringComparison.OrdinalIgnoreCase)
                || t.Equals($"[{SectionDisabledPacks}]", StringComparison.OrdinalIgnoreCase)
                || t.Equals($"[{SectionBlockPacks}]", StringComparison.OrdinalIgnoreCase)
                || t.Equals($"[{SectionCustomAllowed}]", StringComparison.OrdinalIgnoreCase)
                || t.Equals($"[{SectionExcluded}]", StringComparison.OrdinalIgnoreCase)
                || t.Equals($"[{SectionAllAllowedSummary}]", StringComparison.OrdinalIgnoreCase);
        });

        return hasStructuredSections
            ? ImportStructured(lines, currentConfig)
            : ImportSimpleList(lines, currentConfig, replaceCustomInSimpleMode);
    }

    private static DomainBackupImportResult ImportStructured(string[] lines, WhitelistConfig? currentConfig)
    {
        var cfg = Presets.DefaultConfig();
        if (currentConfig != null)
        {
            cfg.AllowLocalNetwork = currentConfig.AllowLocalNetwork;
            cfg.SniInspectionEnabled = currentConfig.SniInspectionEnabled;
            cfg.LearningMode = currentConfig.LearningMode;
        }
        cfg.FailClosed = true;

        var invalidPatterns = new List<string>();
        var summaryAllowedCandidates = new List<string>();
        string currentSection = "";

        var builtInKosherDefaults = new HashSet<string>(
            Presets.Find(Presets.IdKosherBlock)?.Domains.Select(DomainMatcher.Normalize) ?? Array.Empty<string>(),
            StringComparer.OrdinalIgnoreCase);

        var builtInLegacyAll = new HashSet<string>(
            Presets.Catalog.SelectMany(d => d.LegacyDomains).Select(DomainMatcher.Normalize),
            StringComparer.OrdinalIgnoreCase);

        foreach (var rawLine in lines)
        {
            string line = StripInlineComment(rawLine).Trim();
            if (line.Length == 0) continue;

            if (line.StartsWith('[') && line.EndsWith(']') && line.Length > 2)
            {
                currentSection = line[1..^1].Trim().ToUpperInvariant();
                continue;
            }

            switch (currentSection)
            {
                case SectionOptions:
                    ParseOptionLine(line, cfg);
                    break;

                case SectionActivePacks:
                {
                    string key = line.Split('|')[0].Trim();
                    var pack = FindBuiltInPack(cfg, key);
                    if (pack != null && !pack.Blocks) pack.Enabled = true;
                    break;
                }

                case SectionDisabledPacks:
                {
                    string key = line.Split('|')[0].Trim();
                    var pack = FindBuiltInPack(cfg, key);
                    if (pack != null && !pack.Blocks) pack.Enabled = false;
                    break;
                }

                case SectionBlockPacks:
                {
                    var parts = line.Split('|');
                    string key = parts[0].Trim();
                    var pack = FindBuiltInPack(cfg, key);
                    if (pack != null && pack.Blocks)
                    {
                        bool explicitlyInactive = parts.Length >= 3 &&
                            string.Equals(parts[2].Trim(), "INACTIVO", StringComparison.OrdinalIgnoreCase);
                        pack.Enabled = !explicitlyInactive;
                    }
                    break;
                }

                case SectionExcluded:
                {
                    var parts = line.Split('|');
                    if (parts.Length >= 2)
                    {
                        string key = parts[0].Trim();
                        string dom = DomainMatcher.Normalize(parts[1]);
                        if (!DomainMatcher.IsValidPattern(dom))
                        {
                            if (!string.IsNullOrWhiteSpace(parts[1])) invalidPatterns.Add(parts[1].Trim());
                            break;
                        }
                        var pack = FindBuiltInPack(cfg, key);
                        if (pack != null && !pack.Excluded.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                        {
                            pack.Excluded.Add(dom);
                        }
                    }
                    break;
                }

                case SectionCustomAllowed:
                {
                    ParseCustomPackEntry(line, Presets.CustomPackName, out string packName, out string domRaw, out bool enabled);
                    string dom = DomainMatcher.Normalize(domRaw);
                    if (!DomainMatcher.IsValidPattern(dom))
                    {
                        if (!string.IsNullOrWhiteSpace(domRaw)) invalidPatterns.Add(domRaw.Trim());
                        break;
                    }

                    // No permitir crear paquete personalizado con nombre de paquete de fábrica
                    if (Presets.Catalog.Any(d => string.Equals(d.Name, packName, StringComparison.OrdinalIgnoreCase)))
                    {
                        packName = Presets.CustomPackName;
                    }

                    var target = EnsureCustomPack(cfg, packName, blocks: false, enabled: enabled);
                    if (!target.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                    {
                        target.Domains.Add(dom);
                    }
                    break;
                }

                case SectionProhibited:
                {
                    ParseCustomPackEntry(line, CustomBlockedPackName, out string packName, out string domRaw, out bool enabled);
                    string dom = DomainMatcher.Normalize(domRaw);
                    if (!DomainMatcher.IsValidPattern(dom))
                    {
                        if (!string.IsNullOrWhiteSpace(domRaw)) invalidPatterns.Add(domRaw.Trim());
                        break;
                    }

                    // Los del bloqueo fijo de fábrica ya los gestiona kosher-block.
                    if (!line.Contains('|') && builtInKosherDefaults.Contains(dom))
                    {
                        break;
                    }

                    var kosherPack = FindBuiltInPack(cfg, Presets.IdKosherBlock);
                    if (kosherPack != null && kosherPack.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                    {
                        break;
                    }

                    if (Presets.Catalog.Any(d => string.Equals(d.Name, packName, StringComparison.OrdinalIgnoreCase)))
                    {
                        packName = CustomBlockedPackName;
                    }

                    var target = EnsureCustomPack(cfg, packName, blocks: true, enabled: enabled);
                    if (!target.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                    {
                        target.Domains.Add(dom);
                    }
                    break;
                }

                case SectionAllAllowedSummary:
                {
                    string dom = DomainMatcher.Normalize(line);
                    if (!DomainMatcher.IsValidPattern(dom))
                    {
                        invalidPatterns.Add(line);
                        break;
                    }
                    summaryAllowedCandidates.Add(dom);
                    break;
                }
            }
        }

        // Aplicar exclusions / catalog sync antes de revisar candidatos extra en el resumen legible
        PresetSync.Apply(cfg);

        if (summaryAllowedCandidates.Count > 0)
        {
            var alreadyCovered = new HashSet<string>(
                cfg.Packs.Where(p => !p.Blocks && p.Enabled)
                    .SelectMany(p => p.Domains)
                    .Select(DomainMatcher.Normalize),
                StringComparer.OrdinalIgnoreCase);

            var excludedInBuiltIn = new HashSet<string>(
                cfg.Packs.Where(p => p.BuiltIn && !p.Blocks)
                    .SelectMany(p => p.Excluded)
                    .Select(DomainMatcher.Normalize),
                StringComparer.OrdinalIgnoreCase);

            foreach (var cand in summaryAllowedCandidates)
            {
                if (alreadyCovered.Contains(cand)) continue;
                if (excludedInBuiltIn.Contains(cand)) continue;
                if (builtInLegacyAll.Contains(cand)) continue;

                var customPack = EnsureCustomPack(cfg, Presets.CustomPackName, blocks: false, enabled: true);
                if (!customPack.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), cand, StringComparison.OrdinalIgnoreCase)))
                {
                    customPack.Domains.Add(cand);
                    alreadyCovered.Add(cand);
                }
            }
            PresetSync.Apply(cfg);
        }

        return BuildSuccessResult(cfg, isFullBackup: true, invalidPatterns);
    }

    private static DomainBackupImportResult ImportSimpleList(
        string[] lines,
        WhitelistConfig? currentConfig,
        bool replaceCustom)
    {
        var cfg = currentConfig is null
            ? Presets.DefaultConfig()
            : WhitelistConfig.FromJson(currentConfig.ToJson());

        cfg.Packs ??= new List<DomainPack>();
        PresetSync.Apply(cfg);

        if (replaceCustom)
        {
            cfg.Packs.RemoveAll(p => !p.BuiltIn);
        }

        bool inBlockSection = false;
        var invalidPatterns = new List<string>();
        int validAdded = 0;

        foreach (var rawLine in lines)
        {
            string line = StripInlineComment(rawLine).Trim();
            if (line.Length == 0) continue;

            if (line.StartsWith('[') && line.EndsWith(']') && line.Length > 2)
            {
                string sec = line[1..^1].Trim().ToUpperInvariant();
                inBlockSection = sec is SimpleBlock or SimpleBlockedAlt or "BLOCK" or "DENY" or SectionProhibited;
                continue;
            }

            bool isBlockLine = inBlockSection;
            string candidate = line;
            if (candidate.StartsWith('-'))
            {
                isBlockLine = true;
                candidate = candidate[1..].Trim();
            }
            else if (candidate.StartsWith('!'))
            {
                isBlockLine = true;
                candidate = candidate[1..].Trim();
            }
            else if (candidate.StartsWith('+'))
            {
                isBlockLine = false;
                candidate = candidate[1..].Trim();
            }

            string dom = DomainMatcher.Normalize(candidate);
            if (!DomainMatcher.IsValidPattern(dom))
            {
                if (!string.IsNullOrWhiteSpace(candidate))
                {
                    invalidPatterns.Add(candidate);
                }
                continue;
            }

            if (isBlockLine)
            {
                var kosher = FindBuiltInPack(cfg, Presets.IdKosherBlock);
                if (kosher != null && kosher.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                {
                    validAdded++;
                    continue;
                }

                var blockPack = EnsureCustomPack(cfg, CustomBlockedPackName, blocks: true, enabled: true);
                if (!blockPack.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                {
                    blockPack.Domains.Add(dom);
                }
                validAdded++;
            }
            else
            {
                // Si estaba excluido de un paquete de fábrica permitidor, restituirlo; sino a Personalizados
                var excludedPacks = cfg.Packs.FindAll(p => p.BuiltIn && !p.Blocks &&
                    p.Excluded.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)));
                if (excludedPacks.Count > 0)
                {
                    foreach (var p in excludedPacks)
                    {
                        p.Excluded.RemoveAll(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase));
                    }
                    validAdded++;
                    continue;
                }

                // Si ya existe en algún paquete habilitado de fábrica, también cuenta como cubierto
                if (cfg.Packs.Any(p => p.BuiltIn && !p.Blocks && p.Enabled &&
                    p.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase))))
                {
                    validAdded++;
                    continue;
                }

                var customPack = EnsureCustomPack(cfg, Presets.CustomPackName, blocks: false, enabled: true);
                if (!customPack.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                {
                    customPack.Domains.Add(dom);
                }
                validAdded++;
            }
        }

        if (validAdded == 0)
        {
            return new DomainBackupImportResult
            {
                Success = false,
                IsFullBackup = false,
                InvalidPatterns = invalidPatterns,
                ErrorMessage = invalidPatterns.Count > 0
                    ? "No se encontraron dominios válidos en el archivo."
                    : "El archivo no contiene dominios para importar."
            };
        }

        PresetSync.Apply(cfg);
        return BuildSuccessResult(cfg, isFullBackup: false, invalidPatterns);
    }

    private static DomainBackupImportResult BuildSuccessResult(
        WhitelistConfig cfg,
        bool isFullBackup,
        List<string> invalidPatterns)
    {
        return new DomainBackupImportResult
        {
            Success = true,
            Config = cfg,
            IsFullBackup = isFullBackup,
            AppliedAllowPatternsCount = cfg.ActivePatterns().Count,
            AppliedBlockPatternsCount = cfg.ActiveBlockPatterns().Count,
            EnabledPacksCount = cfg.Packs.Count(p => p.Enabled && !p.Blocks),
            InvalidPatterns = invalidPatterns
        };
    }

    private static void ParseOptionLine(string line, WhitelistConfig cfg)
    {
        int eq = line.IndexOf('=');
        if (eq <= 0) return;
        string key = line[..eq].Trim();
        string val = line[(eq + 1)..].Trim();
        if (!bool.TryParse(val, out bool b)) return;

        if (string.Equals(key, "AllowLocalNetwork", StringComparison.OrdinalIgnoreCase))
            cfg.AllowLocalNetwork = b;
        else if (string.Equals(key, "SniInspectionEnabled", StringComparison.OrdinalIgnoreCase))
            cfg.SniInspectionEnabled = b;
        else if (string.Equals(key, "LearningMode", StringComparison.OrdinalIgnoreCase))
            cfg.LearningMode = b;
    }

    private static void ParseCustomPackEntry(
        string line,
        string defaultPackName,
        out string packName,
        out string domainRaw,
        out bool enabled)
    {
        var parts = line.Split('|');
        if (parts.Length == 1)
        {
            packName = defaultPackName;
            domainRaw = parts[0].Trim();
            enabled = true;
            return;
        }

        packName = string.IsNullOrWhiteSpace(parts[0]) ? defaultPackName : parts[0].Trim();
        domainRaw = parts[1].Trim();
        enabled = parts.Length < 3 || !string.Equals(parts[2].Trim(), "INACTIVO", StringComparison.OrdinalIgnoreCase);
    }

    private static DomainPack? FindBuiltInPack(WhitelistConfig cfg, string keyOrName)
    {
        if (string.IsNullOrWhiteSpace(keyOrName)) return null;
        return cfg.Packs.FirstOrDefault(p =>
            p.BuiltIn &&
            (string.Equals(p.Id, keyOrName, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(p.Name, keyOrName, StringComparison.OrdinalIgnoreCase)));
    }

    private static DomainPack EnsureCustomPack(WhitelistConfig cfg, string name, bool blocks, bool enabled)
    {
        var existing = cfg.Packs.FirstOrDefault(p =>
            !p.BuiltIn &&
            p.Blocks == blocks &&
            string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase));
        if (existing != null)
        {
            if (enabled) existing.Enabled = true;
            return existing;
        }

        var created = new DomainPack
        {
            Id = null,
            Name = name,
            BuiltIn = false,
            Blocks = blocks,
            Enabled = enabled,
            Domains = new List<string>()
        };
        cfg.Packs.Add(created);
        return created;
    }

    private static string StripInlineComment(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return string.Empty;
        string trimmed = raw.TrimStart();
        if (trimmed.StartsWith('#')) return string.Empty;
        int hash = raw.IndexOf('#');
        return hash >= 0 ? raw[..hash] : raw;
    }

    private static string ToBoolLiteral(bool v) => v ? "true" : "false";
}
