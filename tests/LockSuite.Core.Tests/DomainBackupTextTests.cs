using System;
using System.Linq;
using LockSuite.Core;
using Xunit;

namespace LockSuite.Core.Tests;

public class DomainBackupTextTests
{
    [Fact]
    public void Export_ContainsAllAllowedAndProhibitedSections()
    {
        var cfg = Presets.DefaultConfig();
        cfg.Packs.Add(new DomainPack
        {
            Name = "Personalizados",
            Enabled = true,
            BuiltIn = false,
            Domains = { "colegio.edu.ar" }
        });
        cfg.Packs.Add(new DomainPack
        {
            Name = DomainBackupText.CustomBlockedPackName,
            Enabled = true,
            BuiltIn = false,
            Blocks = true,
            Domains = { "sitio-malo.com" }
        });

        string txt = DomainBackupText.Export(cfg, new DateTimeOffset(2026, 12, 16, 15, 0, 0, TimeSpan.FromHours(-3)));

        Assert.Contains("[OPCIONES]", txt);
        Assert.Contains("[PAQUETES_PERMITIDOS_ACTIVOS]", txt);
        Assert.Contains("[PAQUETES_PERMITIDOS_DESACTIVADOS]", txt);
        Assert.Contains("[PAQUETES_BLOQUEO]", txt);
        Assert.Contains("[DOMINIOS_PERMITIDOS_PERSONALIZADOS]", txt);
        Assert.Contains("[DOMINIOS_PROHIBIDOS]", txt);
        Assert.Contains("[RESUMEN_TODOS_LOS_DOMINIOS_PERMITIDOS]", txt);

        Assert.Contains("mail.google.com", txt);
        Assert.Contains("colegio.edu.ar", txt);
        Assert.Contains("www.google.com", txt);
        Assert.Contains("sitio-malo.com", txt);
    }

    [Fact]
    public void Import_FullBackupRoundTrip_PreservesPacksOptionsExclusionsAndCustomBlocks()
    {
        var original = Presets.DefaultConfig();
        original.AllowLocalNetwork = true;
        original.SniInspectionEnabled = false;
        original.LearningMode = false;

        original.Packs.Single(p => p.Id == Presets.IdGoogleMeet).Enabled = true;
        original.Packs.Single(p => p.Id == Presets.IdGmail).Enabled = false;
        original.Packs.Single(p => p.Id == Presets.IdGmail).Excluded.Add("keep.google.com");
        PresetSync.Apply(original);

        original.Packs.Add(new DomainPack
        {
            Name = "Personalizados",
            Enabled = true,
            BuiltIn = false,
            Domains = { "escuela.edu.ar", "=exacto.org" }
        });
        original.Packs.Add(new DomainPack
        {
            Name = DomainBackupText.CustomBlockedPackName,
            Enabled = true,
            BuiltIn = false,
            Blocks = true,
            Domains = { "bloqueado-custom.net" }
        });

        string exported = DomainBackupText.Export(original);
        var res = DomainBackupText.Import(exported);

        Assert.True(res.Success, res.ErrorMessage);
        Assert.True(res.IsFullBackup);
        Assert.NotNull(res.Config);

        var imported = res.Config!;
        Assert.True(imported.AllowLocalNetwork);
        Assert.False(imported.SniInspectionEnabled);
        Assert.False(imported.LearningMode);
        Assert.True(imported.FailClosed);

        Assert.True(imported.IsAllowed("meet.google.com"));
        Assert.False(imported.IsAllowed("mail.google.com"));
        Assert.True(imported.IsAllowed("escuela.edu.ar"));
        Assert.True(imported.IsAllowed("exacto.org"));
        Assert.False(imported.IsAllowed("sub.exacto.org"));

        Assert.False(imported.IsAllowed("www.google.com"));
        Assert.False(imported.IsAllowed("bloqueado-custom.net"));
        Assert.True(imported.IsHardBlocked("bloqueado-custom.net"));

        var gmailPack = imported.Packs.Single(p => p.Id == Presets.IdGmail);
        Assert.Contains("keep.google.com", gmailPack.Excluded);
        Assert.DoesNotContain("keep.google.com", gmailPack.Domains);
    }

    [Fact]
    public void Import_SimpleDomainList_ParsesAllowedProhibitedAndSkipsInvalid()
    {
        string simpleTxt = """
            # Lista manual
            [PERMITIDOS]
            sitio-escuela.com
            co.il
            +otra-pagina.org # comentario

            [PROHIBIDOS]
            portal-no-kosher.com
            com
            """;

        var current = Presets.DefaultConfig();
        var res = DomainBackupText.Import(simpleTxt, current, replaceCustomInSimpleMode: false);

        Assert.True(res.Success, res.ErrorMessage);
        Assert.False(res.IsFullBackup);
        Assert.NotNull(res.Config);
        Assert.Contains("co.il", res.InvalidPatterns);
        Assert.Contains("com", res.InvalidPatterns);

        var cfg = res.Config!;
        Assert.True(cfg.IsAllowed("sitio-escuela.com"));
        Assert.True(cfg.IsAllowed("otra-pagina.org"));
        Assert.False(cfg.IsAllowed("portal-no-kosher.com"));
        Assert.True(cfg.IsHardBlocked("portal-no-kosher.com"));
        // Preserva el bloqueo fijo kosher
        Assert.False(cfg.IsAllowed("www.google.com"));
    }

    [Fact]
    public void Import_EmptyOrAllInvalid_ReturnsFailure()
    {
        var empty = DomainBackupText.Import("   \n# solo comentario");
        Assert.False(empty.Success);

        var bad = DomainBackupText.Import("com\nco.il\n192.168.1.1");
        Assert.False(bad.Success);
        Assert.Equal(3, bad.InvalidPatterns.Count);
    }

    [Fact]
    public void ExportAndImport_PreservesCustomPackNamesWithHashPipeAndBackslash()
    {
        var cfg = Presets.DefaultConfig();
        cfg.Packs.Add(new DomainPack
        {
            Name = @"Grupo #1 | Secundaria \ A",
            Enabled = true,
            BuiltIn = false,
            Domains = { "escuela-especial.org" }
        });
        cfg.Packs.Add(new DomainPack
        {
            Name = "#InicioHash",
            Enabled = false,
            BuiltIn = false,
            Domains = { "inactivo.org" }
        });
        cfg.Packs.Add(new DomainPack
        {
            Name = "Bloqueo #2 | Extra",
            Enabled = true,
            BuiltIn = false,
            Blocks = true,
            Domains = { "malo-especial.com" }
        });

        string exported = DomainBackupText.Export(cfg);
        Assert.Contains(@"Grupo \#1 \| Secundaria \\ A | escuela-especial.org | ACTIVO", exported);
        Assert.Contains(@"\#InicioHash | inactivo.org | INACTIVO", exported);
        Assert.Contains(@"Bloqueo \#2 \| Extra | malo-especial.com | ACTIVO", exported);

        var res = DomainBackupText.Import(exported);
        Assert.True(res.Success, res.ErrorMessage);
        var imported = res.Config!;

        var p1 = imported.Packs.Single(p => !p.BuiltIn && !p.Blocks && p.Domains.Contains("escuela-especial.org"));
        Assert.Equal(@"Grupo #1 | Secundaria \ A", p1.Name);
        Assert.True(p1.Enabled);

        var p2 = imported.Packs.Single(p => !p.BuiltIn && !p.Blocks && p.Domains.Contains("inactivo.org"));
        Assert.Equal("#InicioHash", p2.Name);
        Assert.False(p2.Enabled);

        var p3 = imported.Packs.Single(p => !p.BuiltIn && p.Blocks && p.Domains.Contains("malo-especial.com"));
        Assert.Equal("Bloqueo #2 | Extra", p3.Name);
        Assert.True(p3.Enabled);
    }

    [Fact]
    public void ImportStructured_BackwardCompatibleWithUnescapedHashAndPipes()
    {
        string legacyText = """
            [PAQUETES_PERMITIDOS_ACTIVOS]
            system | Esenciales del sistema

            [DOMINIOS_PERMITIDOS_PERSONALIZADOS]
            Grupo #1 | A | B | colegio.edu.ar | ACTIVO # comentario final
            SinEstado #2 | otro.org
            """;

        var res = DomainBackupText.Import(legacyText);
        Assert.True(res.Success, res.ErrorMessage);

        var cfg = res.Config!;
        var p1 = cfg.Packs.Single(p => !p.BuiltIn && p.Domains.Contains("colegio.edu.ar"));
        Assert.Equal("Grupo #1 | A | B", p1.Name);
        Assert.True(p1.Enabled);

        var p2 = cfg.Packs.Single(p => !p.BuiltIn && p.Domains.Contains("otro.org"));
        Assert.Equal("SinEstado #2", p2.Name);
        Assert.True(p2.Enabled);
    }

    [Fact]
    public void ImportStructured_IgnoresSummaryWhenRealStructuredSectionsExist_AndUsesSummaryOtherwise()
    {
        string withRealSections = """
            [PAQUETES_PERMITIDOS_ACTIVOS]
            system | Esenciales del sistema

            [PAQUETES_PERMITIDOS_DESACTIVADOS]
            gmail | Gmail

            [DOMINIOS_PERMITIDOS_PERSONALIZADOS]
            Personalizados | permitido-real.org | ACTIVO

            [RESUMEN_TODOS_LOS_DOMINIOS_PERMITIDOS]
            mail.google.com
            no-debe-filtrarse.org
            """;

        var res1 = DomainBackupText.Import(withRealSections);
        Assert.True(res1.Success, res1.ErrorMessage);
        Assert.False(res1.Config!.IsAllowed("mail.google.com"));
        Assert.False(res1.Config.IsAllowed("no-debe-filtrarse.org"));
        Assert.True(res1.Config.IsAllowed("permitido-real.org"));

        string summaryOnly = """
            [RESUMEN_TODOS_LOS_DOMINIOS_PERMITIDOS]
            solo-resumen.org
            """;

        var res2 = DomainBackupText.Import(summaryOnly);
        Assert.True(res2.Success, res2.ErrorMessage);
        Assert.True(res2.Config!.IsAllowed("solo-resumen.org"));
    }

    [Fact]
    public void ImportStructured_ProhibitedCustomPackKeepsKosherOverlap_AndInactiveKosherExtrasStayInactive()
    {
        var cfg = Presets.DefaultConfig();
        var kosher = cfg.Packs.Single(p => p.Id == Presets.IdKosherBlock);
        kosher.Enabled = false;
        kosher.Domains.Add("extra-inactivo.com");

        cfg.Packs.Add(new DomainPack
        {
            Name = "BloqueoCustom",
            Enabled = true,
            BuiltIn = false,
            Blocks = true,
            Domains = { "www.google.com", "otro-malo.com" }
        });

        string exported = DomainBackupText.Export(cfg);
        Assert.Contains("extra-inactivo.com | INACTIVO", exported);

        var res = DomainBackupText.Import(exported);
        Assert.True(res.Success, res.ErrorMessage);
        var imported = res.Config!;

        var importedKosher = imported.Packs.Single(p => p.Id == Presets.IdKosherBlock);
        Assert.False(importedKosher.Enabled);
        Assert.Contains("extra-inactivo.com", importedKosher.Domains);
        Assert.False(imported.IsHardBlocked("extra-inactivo.com"));

        var importedCustomBlock = imported.Packs.Single(p => !p.BuiltIn && p.Blocks && p.Name == "BloqueoCustom");
        Assert.Contains("www.google.com", importedCustomBlock.Domains);
        Assert.Contains("otro-malo.com", importedCustomBlock.Domains);
        Assert.True(imported.IsHardBlocked("www.google.com"));
        Assert.True(imported.IsHardBlocked("otro-malo.com"));
    }

    [Fact]
    public void Import_DetectsStructuredWithInlineComments_AndFailsIfNothingValidApplied()
    {
        string commentedHeader = """
            [PAQUETES_PERMITIDOS_ACTIVOS] # comentario en encabezado
            system | Esenciales del sistema
            """;
        var ok = DomainBackupText.Import(commentedHeader);
        Assert.True(ok.Success, ok.ErrorMessage);
        Assert.True(ok.IsFullBackup);

        string onlyCommentedHeader = """
            # [PAQUETES_PERMITIDOS_ACTIVOS]
            sitio-simple.org
            """;
        var simple = DomainBackupText.Import(onlyCommentedHeader);
        Assert.True(simple.Success, simple.ErrorMessage);
        Assert.False(simple.IsFullBackup);

        string emptyStructured = """
            [PAQUETES_PERMITIDOS_ACTIVOS]
            paquete-que-no-existe | Falso

            [DOMINIOS_PERMITIDOS_PERSONALIZADOS]
            Personalizados | com | ACTIVO
            Personalizados | 192.168.1.1 | ACTIVO
            """;
        var failed = DomainBackupText.Import(emptyStructured);
        Assert.False(failed.Success);
        Assert.True(failed.IsFullBackup);
        Assert.Contains("com", failed.InvalidPatterns);
        Assert.Contains("192.168.1.1", failed.InvalidPatterns);
    }

    [Fact]
    public void ImportSimpleList_DoesNotRemoveExcludedFromDisabledBuiltIn_AndDoesNotReactivateDisabledCustom()
    {
        var current = Presets.DefaultConfig();
        var docs = current.Packs.Single(p => p.Id == Presets.IdGoogleDocs);
        docs.Enabled = false;
        docs.Excluded.Add("forms.google.com");

        current.Packs.Add(new DomainPack
        {
            Name = Presets.CustomPackName,
            BuiltIn = false,
            Blocks = false,
            Enabled = false,
            Domains = { "apagado-previo.org" }
        });

        string simpleTxt = """
            forms.google.com
            nuevo-importado.org
            """;

        var res = DomainBackupText.Import(simpleTxt, current, replaceCustomInSimpleMode: false);
        Assert.True(res.Success, res.ErrorMessage);
        var imported = res.Config!;

        // forms.google.com sigue excluido en el paquete deshabilitado y fue agregado para quedar permitido
        var importedDocs = imported.Packs.Single(p => p.Id == Presets.IdGoogleDocs);
        Assert.Contains("forms.google.com", importedDocs.Excluded);
        Assert.True(imported.IsAllowed("forms.google.com"));
        Assert.True(imported.IsAllowed("nuevo-importado.org"));

        // "Personalizados" previo permanece deshabilitado y sus dominios no se reactivan
        var oldCustom = imported.Packs.Single(p => !p.BuiltIn && p.Name == Presets.CustomPackName);
        Assert.False(oldCustom.Enabled);
        Assert.False(imported.IsAllowed("apagado-previo.org"));

        var importedPack = imported.Packs.Single(p => !p.BuiltIn && p.Name == Presets.CustomPackName + " (importados)");
        Assert.True(importedPack.Enabled);
        Assert.Contains("nuevo-importado.org", importedPack.Domains);
    }
}
