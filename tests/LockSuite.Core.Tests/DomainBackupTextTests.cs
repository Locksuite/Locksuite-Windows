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
}
