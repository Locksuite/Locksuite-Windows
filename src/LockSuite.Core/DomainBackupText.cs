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
        if (config.EnabledExtensions != null)
        {
            var extList = ExtensionsCatalog.NormalizeEnabledIds(config.EnabledExtensions);
            sb.AppendLine($"EnabledExtensions={string.Join(",", extList)}");
        }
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
            string escapedName = EscapePackField(p.Name);
            foreach (var d in (p.Domains ?? new List<string>()).Where(x => !string.IsNullOrWhiteSpace(x)))
            {
                sb.AppendLine($"{escapedName} | {d.Trim()} | {state}");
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

        var builtInKosherDefaults = new HashSet<string>(
            Presets.Find(Presets.IdKosherBlock)?.Domains.Select(DomainMatcher.Normalize) ?? Array.Empty<string>(),
            StringComparer.OrdinalIgnoreCase);

        sb.AppendLine($"[{SectionProhibited}]");
        sb.AppendLine("# Dominios PROHIBIDOS (bloqueo fijo kosher + bloqueos personalizados):");
        foreach (var p in packs.Where(p => p.Blocks))
        {
            sb.AppendLine($"# --- {p.Name} ({(p.Enabled ? "ACTIVO" : "INACTIVO")}) ---");
            string escapedName = EscapePackField(p.Name);
            foreach (var d in (p.Domains ?? new List<string>()).Where(x => !string.IsNullOrWhiteSpace(x)))
            {
                if (p.BuiltIn)
                {
                    if (!p.Enabled && !builtInKosherDefaults.Contains(DomainMatcher.Normalize(d)))
                    {
                        sb.AppendLine($"{escapedName} | {d.Trim()} | INACTIVO");
                    }
                    else
                    {
                        sb.AppendLine(d.Trim());
                    }
                }
                else
                {
                    sb.AppendLine($"{escapedName} | {d.Trim()} | {(p.Enabled ? "ACTIVO" : "INACTIVO")}");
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
            string t = StripInlineComment(l).Trim();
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
            if (currentConfig.EnabledExtensions != null)
            {
                cfg.EnabledExtensions = ExtensionsCatalog.NormalizeEnabledIds(currentConfig.EnabledExtensions);
            }
        }
        cfg.FailClosed = true;

        bool hasRealAllowedSections = lines.Any(l =>
        {
            string t = StripInlineComment(l).Trim();
            return t.Equals($"[{SectionActivePacks}]", StringComparison.OrdinalIgnoreCase)
                || t.Equals($"[{SectionDisabledPacks}]", StringComparison.OrdinalIgnoreCase)
                || t.Equals($"[{SectionCustomAllowed}]", StringComparison.OrdinalIgnoreCase);
        });

        var invalidPatterns = new List<string>();
        var summaryAllowedCandidates = new List<string>();
        string currentSection = "";
        bool appliedAnything = false;

        var builtInKosherDefaults = new HashSet<string>(
            Presets.Find(Presets.IdKosherBlock)?.Domains.Select(DomainMatcher.Normalize) ?? Array.Empty<string>(),
            StringComparer.OrdinalIgnoreCase);

        var builtInLegacyAll = new HashSet<string>(
            Presets.Catalog.SelectMany(d => d.LegacyDomains).Select(DomainMatcher.Normalize),
            StringComparer.OrdinalIgnoreCase);

        foreach (var rawLine in lines)
        {
            bool preserveHash = currentSection is SectionCustomAllowed or SectionProhibited;
            string line = StripInlineComment(rawLine, preserveHashBeforePipe: preserveHash).Trim();
            if (line.Length == 0) continue;

            if (line.StartsWith('[') && line.EndsWith(']') && line.Length > 2)
            {
                currentSection = line[1..^1].Trim().ToUpperInvariant();
                continue;
            }

            switch (currentSection)
            {
                case SectionOptions:
                    if (ParseOptionLine(line, cfg))
                    {
                        appliedAnything = true;
                    }
                    break;

                case SectionActivePacks:
                {
                    string key = line.Split('|')[0].Trim();
                    var pack = FindBuiltInPack(cfg, key);
                    if (pack != null && !pack.Blocks)
                    {
                        pack.Enabled = true;
                        appliedAnything = true;
                    }
                    break;
                }

                case SectionDisabledPacks:
                {
                    string key = line.Split('|')[0].Trim();
                    var pack = FindBuiltInPack(cfg, key);
                    if (pack != null && !pack.Blocks)
                    {
                        pack.Enabled = false;
                        appliedAnything = true;
                    }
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
                        appliedAnything = true;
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
                        if (pack != null)
                        {
                            if (!pack.Excluded.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                            {
                                pack.Excluded.Add(dom);
                            }
                            appliedAnything = true;
                        }
                    }
                    break;
                }

                case SectionCustomAllowed:
                {
                    ParseCustomPackEntry(line, Presets.CustomPackName, out string packName, out string domRaw, out bool enabled, out _);
                    string dom = DomainMatcher.Normalize(domRaw);
                    if (!DomainMatcher.IsValidPattern(dom))
                    {
                        if (!string.IsNullOrWhiteSpace(domRaw)) invalidPatterns.Add(domRaw.Trim());
                        break;
                    }

                    // No permitir crear paquete personalizado con nombre/id de paquete de fábrica
                    if (Presets.Catalog.Any(d =>
                            string.Equals(d.Name, packName, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(d.Id, packName, StringComparison.OrdinalIgnoreCase)))
                    {
                        packName = Presets.CustomPackName;
                    }

                    var target = EnsureCustomPack(cfg, packName, blocks: false, enabled: enabled);
                    if (!target.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                    {
                        target.Domains.Add(dom);
                    }
                    appliedAnything = true;
                    break;
                }

                case SectionProhibited:
                {
                    ParseCustomPackEntry(line, CustomBlockedPackName, out string packName, out string domRaw, out bool enabled, out bool hasPackSeparator);
                    string dom = DomainMatcher.Normalize(domRaw);
                    if (!DomainMatcher.IsValidPattern(dom))
                    {
                        if (!string.IsNullOrWhiteSpace(domRaw)) invalidPatterns.Add(domRaw.Trim());
                        break;
                    }

                    var kosherPack = FindBuiltInPack(cfg, Presets.IdKosherBlock);

                    if (!hasPackSeparator)
                    {
                        // Los del bloqueo fijo de fábrica ya los gestiona kosher-block.
                        if (builtInKosherDefaults.Contains(dom))
                        {
                            break;
                        }
                        if (kosherPack != null && kosherPack.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                        {
                            break;
                        }
                    }
                    else
                    {
                        var builtInMatch = FindBuiltInPack(cfg, packName);
                        if (builtInMatch != null && builtInMatch.Blocks)
                        {
                            if (!builtInMatch.Enabled || enabled)
                            {
                                if (!builtInMatch.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                                {
                                    builtInMatch.Domains.Add(dom);
                                }
                                appliedAnything = true;
                                break;
                            }

                            // El archivo marcaba este extra como INACTIVO pero kosher-block está activo:
                            // conservarlo en un paquete inactivo separado sin desactivar kosher-block.
                            var inactivePack = EnsureCustomPackWithExactState(cfg, CustomBlockedPackName + " (inactivos)", blocks: true, enabled: false);
                            if (!inactivePack.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                            {
                                inactivePack.Domains.Add(dom);
                            }
                            appliedAnything = true;
                            break;
                        }

                        if (Presets.Catalog.Any(d =>
                                string.Equals(d.Name, packName, StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(d.Id, packName, StringComparison.OrdinalIgnoreCase)))
                        {
                            packName = CustomBlockedPackName;
                        }
                    }

                    var target = EnsureCustomPack(cfg, packName, blocks: true, enabled: enabled);
                    if (!target.Domains.Exists(x => string.Equals(DomainMatcher.Normalize(x), dom, StringComparison.OrdinalIgnoreCase)))
                    {
                        target.Domains.Add(dom);
                    }
                    appliedAnything = true;
                    break;
                }

                case SectionAllAllowedSummary:
                {
                    if (hasRealAllowedSections) break;

                    string dom = DomainMatcher.Normalize(line);
                    if (!DomainMatcher.IsValidPattern(dom))
                    {
                        invalidPatterns.Add(line);
                        break;
                    }
                    summaryAllowedCandidates.Add(dom);
                    appliedAnything = true;
                    break;
                }
            }
        }

        if (!appliedAnything)
        {
            return new DomainBackupImportResult
            {
                Success = false,
                IsFullBackup = true,
                InvalidPatterns = invalidPatterns,
                ErrorMessage = invalidPatterns.Count > 0
                    ? "No se encontraron opciones, paquetes ni dominios válidos en el archivo."
                    : "El respaldo no contiene opciones, paquetes ni dominios para importar."
            };
        }

        // Aplicar exclusions / catalog sync antes de revisar candidatos extra en el resumen legible
        PresetSync.Apply(cfg);

        if (!hasRealAllowedSections && summaryAllowedCandidates.Count > 0)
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
                // Si estaba excluido de un paquete de fábrica permitidor ACTIVO, restituirlo; sino a Personalizados
                var excludedPacks = cfg.Packs.FindAll(p => p.BuiltIn && !p.Blocks && p.Enabled &&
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

                var customPack = EnsureActiveCustomPackForSimpleImport(cfg, Presets.CustomPackName);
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

    private static bool ParseOptionLine(string line, WhitelistConfig cfg)
    {
        int eq = line.IndexOf('=');
        if (eq <= 0) return false;
        string key = line[..eq].Trim();
        string val = line[(eq + 1)..].Trim();
        if (string.Equals(key, "EnabledExtensions", StringComparison.OrdinalIgnoreCase))
        {
            var parts = val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            cfg.EnabledExtensions = ExtensionsCatalog.NormalizeEnabledIds(parts);
            return true;
        }

        if (!bool.TryParse(val, out bool b)) return false;

        if (string.Equals(key, "AllowLocalNetwork", StringComparison.OrdinalIgnoreCase))
        {
            cfg.AllowLocalNetwork = b;
            return true;
        }
        if (string.Equals(key, "SniInspectionEnabled", StringComparison.OrdinalIgnoreCase))
        {
            cfg.SniInspectionEnabled = b;
            return true;
        }
        if (string.Equals(key, "LearningMode", StringComparison.OrdinalIgnoreCase))
        {
            cfg.LearningMode = b;
            return true;
        }
        return false;
    }

    private static void ParseCustomPackEntry(
        string line,
        string defaultPackName,
        out string packName,
        out string domainRaw,
        out bool enabled,
        out bool hasPackSeparator)
    {
        var parts = SplitUnescapedPipes(line);
        if (parts.Count == 1)
        {
            hasPackSeparator = false;
            packName = defaultPackName;
            domainRaw = UnescapePackField(parts[0]).Trim();
            enabled = true;
            return;
        }

        hasPackSeparator = true;
        string last = parts[^1].Trim();
        if (parts.Count >= 3 &&
            (string.Equals(last, "ACTIVO", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(last, "INACTIVO", StringComparison.OrdinalIgnoreCase)))
        {
            enabled = !string.Equals(last, "INACTIVO", StringComparison.OrdinalIgnoreCase);
            domainRaw = parts[^2].Trim();
            string rawPackName = string.Join('|', parts.Take(parts.Count - 2));
            packName = UnescapePackField(rawPackName).Trim();
        }
        else
        {
            enabled = true;
            domainRaw = last;
            string rawPackName = string.Join('|', parts.Take(parts.Count - 1));
            packName = UnescapePackField(rawPackName).Trim();
        }

        if (string.IsNullOrWhiteSpace(packName))
        {
            packName = defaultPackName;
        }
    }

    private static List<string> SplitUnescapedPipes(string line)
    {
        var parts = new List<string>();
        var sb = new StringBuilder(line.Length);
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '\\' && i + 1 < line.Length && line[i + 1] is '\\' or '|' or '#')
            {
                sb.Append('\\').Append(line[i + 1]);
                i++;
                continue;
            }
            if (c == '|')
            {
                parts.Add(sb.ToString());
                sb.Clear();
                continue;
            }
            sb.Append(c);
        }
        parts.Add(sb.ToString());
        return parts;
    }

    private static string EscapePackField(string value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        return value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("|", "\\|", StringComparison.Ordinal)
            .Replace("#", "\\#", StringComparison.Ordinal);
    }

    private static string UnescapePackField(string value)
    {
        if (string.IsNullOrEmpty(value) || value.IndexOf('\\') < 0) return value;
        var sb = new StringBuilder(value.Length);
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '\\' && i + 1 < value.Length && value[i + 1] is '\\' or '|' or '#')
            {
                sb.Append(value[i + 1]);
                i++;
                continue;
            }
            sb.Append(c);
        }
        return sb.ToString();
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

    private static DomainPack EnsureCustomPackWithExactState(WhitelistConfig cfg, string baseName, bool blocks, bool enabled)
    {
        string candidate = baseName;
        int n = 2;
        while (true)
        {
            var existing = cfg.Packs.FirstOrDefault(p =>
                !p.BuiltIn &&
                p.Blocks == blocks &&
                string.Equals(p.Name, candidate, StringComparison.OrdinalIgnoreCase));
            if (existing == null)
            {
                var created = new DomainPack
                {
                    Id = null,
                    Name = candidate,
                    BuiltIn = false,
                    Blocks = blocks,
                    Enabled = enabled,
                    Domains = new List<string>()
                };
                cfg.Packs.Add(created);
                return created;
            }
            if (existing.Enabled == enabled) return existing;
            candidate = $"{baseName} {n++}";
        }
    }

    private static DomainPack EnsureActiveCustomPackForSimpleImport(WhitelistConfig cfg, string preferredName)
    {
        var existing = cfg.Packs.FirstOrDefault(p =>
            !p.BuiltIn &&
            !p.Blocks &&
            string.Equals(p.Name, preferredName, StringComparison.OrdinalIgnoreCase));
        if (existing != null)
        {
            if (existing.Enabled) return existing;
            return EnsureCustomPackWithExactState(cfg, preferredName + " (importados)", blocks: false, enabled: true);
        }

        var created = new DomainPack
        {
            Id = null,
            Name = preferredName,
            BuiltIn = false,
            Blocks = false,
            Enabled = true,
            Domains = new List<string>()
        };
        cfg.Packs.Add(created);
        return created;
    }

    private static string StripInlineComment(string raw, bool preserveHashBeforePipe = false)
    {
        if (string.IsNullOrEmpty(raw)) return string.Empty;
        string trimmed = raw.TrimStart();
        if (trimmed.StartsWith('#')) return string.Empty;

        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] == '\\' && i + 1 < raw.Length && raw[i + 1] is '\\' or '|' or '#')
            {
                i++;
                continue;
            }
            if (raw[i] == '#')
            {
                if (preserveHashBeforePipe && HasUnescapedPipeAfter(raw, i))
                {
                    continue;
                }
                return raw[..i];
            }
        }
        return raw;
    }

    private static bool HasUnescapedPipeAfter(string raw, int index)
    {
        for (int i = index + 1; i < raw.Length; i++)
        {
            if (raw[i] == '\\' && i + 1 < raw.Length && raw[i + 1] is '\\' or '|' or '#')
            {
                i++;
                continue;
            }
            if (raw[i] == '|') return true;
        }
        return false;
    }

    private static string ToBoolLiteral(bool v) => v ? "true" : "false";
}
