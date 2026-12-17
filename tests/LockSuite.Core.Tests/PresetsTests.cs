using System;
using System.Collections.Generic;
using System.Linq;
using LockSuite.Core;
using Xunit;

namespace LockSuite.Core.Tests;

/// <summary>
/// Invariantes de los paquetes de fabrica (sesion 9):
///   - cada boton habilita lo que su servicio necesita;
///   - NINGUNA combinacion de paquetes de fabrica abre el buscador de Google, Gemini, YouTube, etc.
/// </summary>
public class PresetsTests
{
    private static WhitelistConfig ConfigWith(params string[] enabledIds)
    {
        var cfg = Presets.DefaultConfig();
        foreach (var p in cfg.Packs)
            p.Enabled = p.Blocks || p.Id == Presets.IdSystem || (p.Id != null && enabledIds.Contains(p.Id));
        return cfg;
    }

    [Fact]
    public void Catalog_HasUniqueIdsAndNames()
    {
        Assert.Equal(Presets.Catalog.Count, Presets.Catalog.Select(d => d.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Equal(Presets.Catalog.Count, Presets.Catalog.Select(d => d.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void Catalog_AllPatternsAreValid()
    {
        foreach (var def in Presets.Catalog)
            foreach (var d in def.Domains)
                Assert.True(DomainMatcher.IsValidPattern(d), $"Patron invalido en '{def.Id}': {d}");
    }

    [Fact]
    public void Catalog_ServiceCardsAreTheTwentyFiveRequestedServices()
    {
        var services = Presets.Catalog.Where(d => d.IsService).Select(d => d.Id).ToList();
        Assert.Equal(new[]
        {
            Presets.IdGmail, Presets.IdGoogleChat, Presets.IdGoogleDrive, Presets.IdGoogleDocs,
            Presets.IdGooglePhotos, Presets.IdGoogleKeep, Presets.IdGoogleCalendar, Presets.IdGoogleContacts,
            Presets.IdGoogleMeet, Presets.IdGoogleTranslate, Presets.IdZoom,
            Presets.IdSefaria, Presets.IdHebrewBooks, Presets.IdAlHaTorah, Presets.IdKolHalashon,
            Presets.IdOtzar, Presets.IdHebcal, Presets.IdMyZmanim,
            Presets.IdProg, Presets.IdMitmachim, Presets.IdKore, Presets.IdJdn, Presets.IdEmess,
            Presets.IdMercadoPago, Presets.IdArca, Presets.IdMiArgentina
        }, services);

        foreach (var def in Presets.Catalog.Where(d => d.IsService))
        {
            Assert.False(string.IsNullOrWhiteSpace(def.Title));
            Assert.False(string.IsNullOrWhiteSpace(def.Description));
            Assert.StartsWith("https://", def.OpenUrl);
        }
    }

    [Fact]
    public void DefaultConfig_KeepsOptionalServicesDisabledUntilEnabledByTutor()
    {
        var cfg = Presets.DefaultConfig();
        Assert.False(cfg.IsAllowed("meet.google.com"));
        Assert.False(cfg.IsAllowed("translate.google.com"));
        Assert.False(cfg.IsAllowed("www.kore.co.il"));
        Assert.False(cfg.IsAllowed("www.jdn.co.il"));
        Assert.False(cfg.IsAllowed("www.emess.co.il"));
        Assert.False(cfg.IsAllowed("media.kcm.fm"));
        Assert.False(cfg.IsAllowed("app.zoom.us"));
        Assert.False(cfg.IsAllowed("www.sefaria.org"));
        Assert.False(cfg.IsAllowed("hebrewbooks.org"));
        Assert.False(cfg.IsAllowed("alhatorah.org"));
        Assert.False(cfg.IsAllowed("www.kolhalashon.com"));
        Assert.False(cfg.IsAllowed("tablet.otzar.org"));
        Assert.False(cfg.IsAllowed("hebcal.com"));
        Assert.False(cfg.IsAllowed("www.myzmanim.com"));
        Assert.False(cfg.IsAllowed("auth.afip.gob.ar"));
        Assert.False(cfg.IsAllowed("mi.argentina.gob.ar"));

        string[] optionalIds =
        {
            Presets.IdGoogleDocs, Presets.IdGoogleKeep, Presets.IdGoogleCalendar, Presets.IdGoogleContacts,
            Presets.IdGoogleMeet, Presets.IdGoogleTranslate, Presets.IdZoom,
            Presets.IdSefaria, Presets.IdHebrewBooks, Presets.IdAlHaTorah, Presets.IdKolHalashon,
            Presets.IdOtzar, Presets.IdHebcal, Presets.IdMyZmanim,
            Presets.IdKore, Presets.IdJdn, Presets.IdEmess, Presets.IdArca, Presets.IdMiArgentina
        };
        foreach (var id in optionalIds)
            Assert.False(cfg.Packs.Single(p => p.Id == id).Enabled, id);
    }

    [Fact]
    public void DefaultConfig_HasEveryPresetAndTheKosherBlockIsActive()
    {
        var cfg = Presets.DefaultConfig();
        Assert.Equal(Presets.Catalog.Count, cfg.Packs.Count);
        var block = cfg.Packs.Single(p => p.Id == Presets.IdKosherBlock);
        Assert.True(block.Blocks);
        Assert.True(block.Enabled);
        Assert.True(block.BuiltIn);
        Assert.All(cfg.Packs, p => Assert.True(p.BuiltIn));
    }

    // ---------------------------------------------------------------------------------
    // Lo que NUNCA tiene que quedar permitido, ni siquiera con todos los paquetes activos
    // ---------------------------------------------------------------------------------

    public static IEnumerable<object[]> NeverAllowedHosts() => new[]
    {
        // Buscador de Google
        "google.com", "www.google.com", "www.google.com.ar", "google.com.ar", "www.google.co.il", "google.co.il",
        "ipv4.google.com", "encrypted.google.com", "images.google.com", "lens.google.com", "news.google.com",
        "books.google.com", "cse.google.com", "search.google.com", "m.google.com", "scholar.google.com",
        "videos.google.com", "shopping.google.com", "encrypted-tbn0.gstatic.com", "t0.gstatic.com",
        // Gemini y otras IA
        "gemini.google.com", "bard.google.com", "gemini.google", "aistudio.google.com", "notebooklm.google.com",
        "labs.google", "assistant.google.com", "jules.google.com", "opal.withgoogle.com", "generativelanguage.googleapis.com", "aiplatform.googleapis.com",
        "us-central1-aiplatform.googleapis.com", "appsgenaiserver-pa.clients6.google.com",
        "alkalimakersuite-pa.clients6.google.com", "alkalicore-pa.clients6.google.com", "alkalicore-pa.googleapis.com",
        "geminiweb-pa.clients6.google.com", "geminiweb-pa.googleapis.com",
        "robinfrontend-pa.googleapis.com", "gemini.gstatic.com",
        // YouTube y video
        "youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be", "i.ytimg.com", "yt3.ggpht.com",
        "rr1---sn-abc.googlevideo.com", "youtubei.googleapis.com", "youtube.googleapis.com",
        "www.youtube-nocookie.com", "yt3.googleusercontent.com",
        // Otros servicios de Google con contenido de terceros y proxies
        "play.google.com", "play-lh.googleusercontent.com", "sites.google.com", "script.google.com",
        "colab.research.google.com", "translate.goog", "example-com.translate.goog", "translate.googleusercontent.com",
        "maps.google.com", "random.scf.usercontent.google.com", "usercontent.google.com",
        "blogger.googleusercontent.com", "webcache.googleusercontent.com", "storage.googleapis.com",
        "firebasestorage.googleapis.com", "workspace.google.com",
        // Streaming y marketplace Mercado Libre, publicidad/tracking y portadas no kosher
        "play.mercadolibre.com.ar", "play.mercadolibre.com",
        "mercadolibre.com.ar", "www.mercadolibre.com.ar", "listado.mercadolibre.com.ar", "articulo.mercadolibre.com.ar",
        "www.zoom.com", "zoom.com",
        "www.argentina.gob.ar", "www.arca.gob.ar", "www.afip.gob.ar", "www.anses.gob.ar",
        "chat.sefaria.org", "advertising.jdn.co.il", "web.whatsapp.com",
        "ads.kore.co.il", "ext.kore.co.il", "lp.kore.co.il",
        "ultra.clicka1.co.il", "clicka1.co.il", "radar.wizzo.media", "api.reader.wizzo.co.il", "ramzi.co.il",
        "static.cloudflareinsights.com", "www.clarity.ms", "www.kcm.fm", "test.emess.co.il",
        "adio.deliveryengine.adswizz.com", "t.me", "api.whatsapp.com", "vk.com",
        // GIFs, redes, publicidad
        "media.tenor.com", "tenor.googleapis.com", "facebook.com", "connect.facebook.net",
        "www.googletagmanager.com", "www.google-analytics.com", "stats.g.doubleclick.net",
        // Hosting generico y sitios publicos de CAs / GitHub
        "github.com", "api.github.com", "githubusercontent.com", "github.io",
        "community.letsencrypt.org", "www.digicert.com",
        "imgur.com", "i.imgur.com",
    }.Select(h => new object[] { h });

    [Theory]
    [MemberData(nameof(NeverAllowedHosts))]
    public void AllPresetsEnabled_NeverAllows(string host)
    {
        var cfg = Presets.DefaultConfig();
        foreach (var p in cfg.Packs) p.Enabled = true;
        Assert.False(cfg.IsAllowed(host), $"'{host}' no deberia estar permitido");
    }

    [Theory]
    [MemberData(nameof(NeverAllowedHosts))]
    public void GooglePacksAlone_NeverAllow_EvenWithoutTheKosherBlock(string host)
    {
        // Defensa en profundidad: las listas de Google por si solas tampoco abren el buscador.
        // (Excepto lo que solo corta el bloqueo fijo: los backends de IA dentro de clients6.)
        if (host.EndsWith(".clients6.google.com", StringComparison.Ordinal)) return;

        var allow = Presets.Catalog
            .Where(d => d.Id is Presets.IdGmail or Presets.IdGoogleChat or Presets.IdGoogleDrive or Presets.IdGoogleDocs
                             or Presets.IdGooglePhotos or Presets.IdGoogleKeep or Presets.IdGoogleCalendar
                             or Presets.IdGoogleContacts or Presets.IdGoogleMeet or Presets.IdGoogleTranslate)
            .SelectMany(d => d.Domains);
        Assert.False(DomainMatcher.IsAllowed(allow, host), $"'{host}' no deberia estar en ninguna lista de Google");
    }

    [Fact]
    public void KosherBlock_CannotBeBypassedByAddingGoogleDotCom()
    {
        var cfg = Presets.DefaultConfig();
        cfg.Packs.Add(new DomainPack { Name = "Personalizados", Enabled = true, Domains = { "google.com", "googleapis.com" } });

        Assert.True(cfg.IsAllowed("mail.google.com"));
        Assert.False(cfg.IsAllowed("www.google.com"));
        Assert.False(cfg.IsAllowed("google.com"));
        Assert.False(cfg.IsAllowed("gemini.google.com"));
        Assert.False(cfg.IsAllowed("generativelanguage.googleapis.com"));
        Assert.True(cfg.IsHardBlocked("www.google.com"));
    }

    [Fact]
    public void KosherBlock_DoesNotBlockLoginOrServices()
    {
        string[] needed =
        {
            "accounts.google.com", "accounts.google.com.ar", "accounts.google.co.il", "accounts.youtube.com",
            "mail.google.com", "chat.google.com", "drive.google.com", "docs.google.com", "photos.google.com",
            "keep.google.com", "meet.google.com", "translate.google.com",
            "ssl.gstatic.com", "www.gstatic.com", "fonts.gstatic.com", "lh3.googleusercontent.com",
            "people-pa.clients6.google.com", "waa-pa.clients6.google.com", "signaler-pa.clients6.google.com"
        };
        foreach (var h in needed)
            Assert.False(Presets.IsKosherBlocked(h), $"El bloqueo fijo no deberia cortar '{h}'");
    }

    // ---------------------------------------------------------------------------------
    // Lo que cada boton tiene que habilitar (con solo ese servicio activo)
    // ---------------------------------------------------------------------------------

    [Theory]
    [InlineData("accounts.google.com")]
    [InlineData("accounts.youtube.com")]
    [InlineData("mail.google.com")]
    [InlineData("gmail.com")]
    [InlineData("imap.gmail.com")]
    [InlineData("ssl.gstatic.com")]
    [InlineData("www.gstatic.com")]
    [InlineData("fonts.gstatic.com")]
    [InlineData("fonts.googleapis.com")]
    [InlineData("apis.google.com")]
    [InlineData("ogs.google.com")]
    [InlineData("clients6.google.com")]
    [InlineData("people-pa.clients6.google.com")]
    [InlineData("signaler-pa.clients6.google.com")]
    [InlineData("waa-pa.clients6.google.com")]
    [InlineData("0.client-channel.google.com")]
    [InlineData("contacts.google.com")]
    [InlineData("lh3.googleusercontent.com")]
    [InlineData("ci3.googleusercontent.com")]
    [InlineData("ci6.googleusercontent.com")]
    [InlineData("mail-attachment.googleusercontent.com")]
    [InlineData("drive-thirdparty.googleusercontent.com")]
    [InlineData("lh3.google.com")]
    [InlineData("calendar.google.com")]
    [InlineData("myaccount.google.com")]
    public void Gmail_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdGmail).IsAllowed(host), host);

    [Theory]
    [InlineData("chat.google.com")]
    [InlineData("chat.usercontent.google.com")]
    [InlineData("accounts.google.com")]
    [InlineData("peoplestack-pa.clients6.google.com")]
    [InlineData("chat-pa.clients6.google.com")]
    [InlineData("lh3.googleusercontent.com")]
    [InlineData("ci3.googleusercontent.com")]
    [InlineData("drive-thirdparty.googleusercontent.com")]
    [InlineData("lh3.google.com")]
    [InlineData("video-downloads.googleusercontent.com")]
    [InlineData("1.client-channel.google.com")]
    [InlineData("www.gstatic.com")]
    public void Chat_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdGoogleChat).IsAllowed(host), host);

    [Fact]
    public void Chat_KeepsYouTubeAndBroadUsercontentBlocked()
    {
        var chat = ConfigWith(Presets.IdGoogleChat);
        Assert.False(chat.IsAllowed("usercontent.google.com"));
        Assert.False(chat.IsAllowed("random.usercontent.google.com"));
        Assert.False(chat.IsAllowed("youtube.googleapis.com"));
        Assert.False(chat.IsAllowed("www.youtube.com"));
        Assert.False(chat.IsAllowed("rr1---sn-abc.googlevideo.com"));
        Assert.False(chat.IsAllowed("i.ytimg.com"));
    }

    [Theory]
    [InlineData("drive.google.com")]
    [InlineData("rr3---sn-abc.c.drive.google.com")]
    [InlineData("docs.google.com")]
    [InlineData("0.docs.google.com")]
    [InlineData("drive.usercontent.google.com")]
    [InlineData("doc-0s-3c-docs.googleusercontent.com")]
    [InlineData("drive-thirdparty.googleusercontent.com")]
    [InlineData("lh3.google.com")]
    [InlineData("lh7-rt.googleusercontent.com")]
    [InlineData("drivefrontend-pa.clients6.google.com")]
    [InlineData("drivefrontend-pa.googleapis.com")]
    [InlineData("www.googleapis.com")]
    [InlineData("content.googleapis.com")]
    [InlineData("contacts.google.com")]
    public void Drive_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdGoogleDrive).IsAllowed(host), host);

    [Theory]
    [InlineData("docs.google.com")]
    [InlineData("0.docs.google.com")]
    [InlineData("sheets.google.com")]
    [InlineData("slides.google.com")]
    [InlineData("forms.google.com")]
    [InlineData("drive.usercontent.google.com")]
    [InlineData("doc-0s-3c-docs.googleusercontent.com")]
    [InlineData("drivefrontend-pa.googleapis.com")]
    [InlineData("inputtools.google.com")]
    [InlineData("lh3.google.com")]
    [InlineData("accounts.google.com")]
    public void Docs_AllowsWhatItNeeds_WithoutOpeningDrive(string host)
    {
        var cfg = ConfigWith(Presets.IdGoogleDocs);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("drive.google.com"));
        Assert.False(cfg.IsAllowed("encrypted-tbn0.gstatic.com"));
    }

    [Theory]
    [InlineData("photos.google.com")]
    [InlineData("photos.fife.usercontent.google.com")]
    [InlineData("lh3.googleusercontent.com")]
    [InlineData("lh3.google.com")]
    [InlineData("photosdata-pa.googleapis.com")]
    [InlineData("photoslibrary.googleapis.com")]
    [InlineData("video-downloads.googleusercontent.com")]
    [InlineData("ap2.googleusercontent.com")]
    [InlineData("photos.app.goo.gl")]
    public void Photos_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdGooglePhotos).IsAllowed(host), host);

    [Theory]
    [InlineData("keep.google.com")]
    [InlineData("notes-pa.googleapis.com")]
    [InlineData("content-keep.googleapis.com")]
    [InlineData("0.client-channel.google.com")]
    [InlineData("contacts.google.com")]
    [InlineData("lh3.google.com")]
    [InlineData("accounts.google.com")]
    public void Keep_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdGoogleKeep).IsAllowed(host), host);

    [Theory]
    [InlineData("meet.google.com")]
    [InlineData("stream.meet.google.com")]
    [InlineData("meetings.googleapis.com")]
    [InlineData("meet.turns.goog")]
    [InlineData("workspace.turns.goog")]
    [InlineData("stun.l.google.com")]
    [InlineData("stun1.l.google.com")]
    [InlineData("stun4.l.google.com")]
    [InlineData("0.client-channel.google.com")]
    [InlineData("calendar.google.com")]
    [InlineData("accounts.google.com")]
    public void Meet_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdGoogleMeet).IsAllowed(host), host);

    [Theory]
    [InlineData("translate.google.com")]
    [InlineData("translate.googleapis.com")]
    [InlineData("translate-pa.googleapis.com")]
    [InlineData("www.gstatic.com")]
    [InlineData("ssl.gstatic.com")]
    [InlineData("fonts.gstatic.com")]
    [InlineData("lh3.google.com")]
    public void Translate_AllowsWhatItNeeds_AndStillBlocksWebProxy(string host)
    {
        var cfg = ConfigWith(Presets.IdGoogleTranslate);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("translate.goog"));
        Assert.False(cfg.IsAllowed("www-youtube-com.translate.goog"));
        Assert.False(cfg.IsAllowed("translate.googleusercontent.com"));
        Assert.False(cfg.IsAllowed("www.google.com"));
    }

    [Theory]
    [InlineData("www.prog.co.il")]
    [InlineData("s3.prog.co.il")]
    [InlineData("challenges.cloudflare.com")]
    [InlineData("www.recaptcha.net")]
    [InlineData("code.jquery.com")]
    [InlineData("cdnjs.cloudflare.com")]
    [InlineData("cdn.jsdelivr.net")]
    [InlineData("www.hebcal.com")]
    [InlineData("prod-progsite-s3.s3.eu-central-1.wasabisys.com")]
    [InlineData("s3.eu-central-003.backblazeb2.com")]
    public void Prog_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdProg).IsAllowed(host), host);

    [Theory]
    [InlineData("mitmachim.top")]
    [InlineData("fonts.googleapis.com")]
    [InlineData("fonts.gstatic.com")]
    [InlineData("accounts.google.com")]
    public void Mitmachim_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdMitmachim).IsAllowed(host), host);

    [Theory]
    [InlineData("kore.co.il")]
    [InlineData("www.kore.co.il")]
    [InlineData("media.kore.co.il")]
    [InlineData("video.kore.co.il")]
    [InlineData("colbass.com")]
    [InlineData("cdn.plyr.io")]
    [InlineData("cdn.jsdelivr.net")]
    [InlineData("challenges.cloudflare.com")]
    public void Kore_AllowsWhatItNeeds_AndBlocksAdsAndTrackers(string host)
    {
        var cfg = ConfigWith(Presets.IdKore);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("ads.kore.co.il"));
        Assert.False(cfg.IsAllowed("ext.kore.co.il"));
        Assert.False(cfg.IsAllowed("ultra.clicka1.co.il"));
        Assert.False(cfg.IsAllowed("radar.wizzo.media"));
    }

    [Theory]
    [InlineData("emess.co.il")]
    [InlineData("www.emess.co.il")]
    [InlineData("media.emess.co.il")]
    [InlineData("media.kcm.fm")]
    [InlineData("live.kcm.fm")]
    [InlineData("kcm.fm")]
    [InlineData("challenges.cloudflare.com")]
    public void Emess_AllowsNewsMediaAndLiveStreams_AndBlocksAdsAndTrackers(string host)
    {
        var cfg = ConfigWith(Presets.IdEmess);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("www.kcm.fm"));
        Assert.False(cfg.IsAllowed("test.emess.co.il"));
        Assert.False(cfg.IsAllowed("ultra.clicka1.co.il"));
        Assert.False(cfg.IsAllowed("clicka1.co.il"));
        Assert.False(cfg.IsAllowed("static.cloudflareinsights.com"));
        Assert.False(cfg.IsAllowed("www.clarity.ms"));
        Assert.False(cfg.IsAllowed("www.youtube.com"));
        Assert.False(cfg.IsAllowed("www.facebook.com"));
        Assert.False(cfg.IsAllowed("adio.deliveryengine.adswizz.com"));
    }

    [Theory]
    [InlineData("calendar.google.com")]
    [InlineData("calendar-pa.googleapis.com")]
    [InlineData("calendarsync-pa.googleapis.com")]
    [InlineData("tasks.google.com")]
    [InlineData("tasks-pa.googleapis.com")]
    [InlineData("contacts.google.com")]
    [InlineData("0.client-channel.google.com")]
    [InlineData("accounts.google.com")]
    public void Calendar_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdGoogleCalendar).IsAllowed(host), host);

    [Theory]
    [InlineData("contacts.google.com")]
    [InlineData("contacts.googleapis.com")]
    [InlineData("people.googleapis.com")]
    [InlineData("lh3.google.com")]
    [InlineData("lh3.googleusercontent.com")]
    [InlineData("accounts.google.com")]
    public void Contacts_AllowsWhatItNeeds(string host)
        => Assert.True(ConfigWith(Presets.IdGoogleContacts).IsAllowed(host), host);

    [Theory]
    [InlineData("app.zoom.us")]
    [InlineData("us02web.zoom.us")]
    [InlineData("st1.zoom.us")]
    [InlineData("zoom.us")]
    [InlineData("zoomapp.cloud")]
    [InlineData("hcaptcha.com")]
    public void Zoom_AllowsClient_AndBlocksMarketingHomepage(string host)
    {
        var cfg = ConfigWith(Presets.IdZoom);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("www.zoom.com"));
        Assert.False(cfg.IsAllowed("zoom.com"));
    }

    [Theory]
    [InlineData("sefaria.org")]
    [InlineData("www.sefaria.org")]
    [InlineData("sefaria.org.il")]
    [InlineData("www.sefaria.org.il")]
    [InlineData("use.typekit.net")]
    [InlineData("p.typekit.net")]
    [InlineData("fonts.googleapis.com")]
    [InlineData("fonts.gstatic.com")]
    public void Sefaria_AllowsTexts_AndBlocksAiChat(string host)
    {
        var cfg = ConfigWith(Presets.IdSefaria);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("chat.sefaria.org"));
        Assert.False(cfg.IsAllowed("www.googletagmanager.com"));
    }

    [Fact]
    public void HebrewBooks_AlHaTorah_KolHalashon_Otzar_Hebcal_MyZmanim_AllowWhatTheyNeed()
    {
        var hb = ConfigWith(Presets.IdHebrewBooks);
        Assert.True(hb.IsAllowed("hebrewbooks.org"));
        Assert.True(hb.IsAllowed("beta.hebrewbooks.org"));
        Assert.True(hb.IsAllowed("download.hebrewbooks.org"));

        var al = ConfigWith(Presets.IdAlHaTorah);
        Assert.True(al.IsAllowed("alhatorah.org"));
        Assert.True(al.IsAllowed("mg.alhatorah.org"));
        Assert.True(al.IsAllowed("users.alhatorah.org"));

        var kh = ConfigWith(Presets.IdKolHalashon);
        Assert.True(kh.IsAllowed("www.kolhalashon.com"));
        Assert.True(kh.IsAllowed("www2.kolhalashon.com"));
        Assert.True(kh.IsAllowed("media-cdn.kolhalashon.com"));
        Assert.True(kh.IsAllowed("js.nagich.co.il"));

        var otzar = ConfigWith(Presets.IdOtzar);
        Assert.True(otzar.IsAllowed("tablet.otzar.org"));
        Assert.True(otzar.IsAllowed("www.otzar.org"));

        var hebcal = ConfigWith(Presets.IdHebcal);
        Assert.True(hebcal.IsAllowed("www.hebcal.com"));
        Assert.False(hebcal.IsAllowed("pagead2.googlesyndication.com"));

        var zmanim = ConfigWith(Presets.IdMyZmanim);
        Assert.True(zmanim.IsAllowed("www.myzmanim.com"));
        Assert.False(zmanim.IsAllowed("static.cloudflareinsights.com"));
    }

    [Theory]
    [InlineData("jdn.co.il")]
    [InlineData("www.jdn.co.il")]
    [InlineData("cdn.jsdelivr.net")]
    [InlineData("challenges.cloudflare.com")]
    public void Jdn_AllowsNews_AndBlocksAdsAndSocial(string host)
    {
        var cfg = ConfigWith(Presets.IdJdn);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("advertising.jdn.co.il"));
        Assert.False(cfg.IsAllowed("ultra.clicka1.co.il"));
        Assert.False(cfg.IsAllowed("x.com"));
        Assert.False(cfg.IsAllowed("t.me"));
    }

    [Theory]
    [InlineData("auth.afip.gob.ar")]
    [InlineData("auth.arca.gob.ar")]
    [InlineData("serviciosweb.afip.gob.ar")]
    [InlineData("servicioscf.afip.gob.ar")]
    [InlineData("portalcf.cloud.arca.gob.ar")]
    [InlineData("monotributo.afip.gob.ar")]
    public void Arca_AllowsClaveFiscal_AndBlocksPublicHomepage(string host)
    {
        var cfg = ConfigWith(Presets.IdArca);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("www.arca.gob.ar"));
        Assert.False(cfg.IsAllowed("www.afip.gob.ar"));
    }

    [Theory]
    [InlineData("mi.argentina.gob.ar")]
    [InlineData("id.argentina.gob.ar")]
    [InlineData("api.argentina.gob.ar")]
    [InlineData("cdn.argentina.gob.ar")]
    [InlineData("mapa-ign.argentina.gob.ar")]
    public void MiArgentina_AllowsPortal_AndBlocksPublicHomepage(string host)
    {
        var cfg = ConfigWith(Presets.IdMiArgentina);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("www.argentina.gob.ar"));
    }

    [Theory]
    [InlineData("www.mercadopago.com.ar")]
    [InlineData("mercadopago.com")]
    [InlineData("www.mercadolibre.com")]
    [InlineData("api.mercadolibre.com")]
    [InlineData("http2.mlstatic.com")]
    public void MercadoPago_AllowsLoginAndApi_AndBlocksMercadoLibreAndMercadoPlay(string host)
    {
        var cfg = ConfigWith(Presets.IdMercadoPago);
        Assert.True(cfg.IsAllowed(host), host);
        Assert.False(cfg.IsAllowed("mercadolibre.com.ar"));
        Assert.False(cfg.IsAllowed("www.mercadolibre.com.ar"));
        Assert.False(cfg.IsAllowed("listado.mercadolibre.com.ar"));
        Assert.False(cfg.IsAllowed("play.mercadolibre.com.ar"));
        Assert.False(cfg.IsAllowed("play.mercadolibre.com"));
        Assert.False(cfg.IsAllowed("sub.www.mercadolibre.com"));
    }

    [Fact]
    public void EachButtonIsIndependent()
    {
        // Gmail solo no habilita Drive ni Chat; Drive solo no habilita Gmail.
        var gmail = ConfigWith(Presets.IdGmail);
        Assert.False(gmail.IsAllowed("drive.google.com"));
        Assert.False(gmail.IsAllowed("chat.google.com"));
        Assert.False(gmail.IsAllowed("photos.google.com"));

        var drive = ConfigWith(Presets.IdGoogleDrive);
        Assert.False(drive.IsAllowed("mail.google.com"));

        var prog = ConfigWith(Presets.IdProg);
        Assert.False(prog.IsAllowed("mitmachim.top"));
        Assert.False(prog.IsAllowed("mail.google.com"));
    }

    [Theory]
    [InlineData("google.com", true)]
    [InlineData("*.google.com", true)]
    [InlineData("gemini.google.com", true)]
    [InlineData("googleapis.com", true)]
    [InlineData("*.googleapis.com", true)]
    [InlineData("gstatic.com", true)]
    [InlineData("*.gstatic.com", true)]
    [InlineData("googleusercontent.com", true)]
    [InlineData("*.googleusercontent.com", true)]
    [InlineData("youtube.com", true)]
    [InlineData("*.youtube.com", true)]
    [InlineData("youtu.be", true)]
    [InlineData("googlevideo.com", true)]
    [InlineData("*.googlevideo.com", true)]
    [InlineData("encrypted-tbn*.gstatic.com", true)]
    [InlineData("encrypted-tbn0.gstatic.com", true)]
    [InlineData("youtubei.googleapis.com", true)]
    [InlineData("play-lh.googleusercontent.com", true)]
    [InlineData("translate.goog", true)]
    [InlineData("*.translate.goog", true)]
    [InlineData("play.google.com", true)]
    [InlineData("aistudio.google.com", true)]
    [InlineData("notebooklm.google.com", true)]
    [InlineData("*-aiplatform.googleapis.com", true)]
    [InlineData("accounts.youtube.com", false)]
    [InlineData("ssl.gstatic.com", false)]
    [InlineData("www.gstatic.com", false)]
    [InlineData("fonts.gstatic.com", false)]
    [InlineData("mail.google.com", false)]
    [InlineData("mitmachim.top", false)]
    public void CoversKosherBlockedSites_Cases(string pattern, bool expected)
        => Assert.Equal(expected, Presets.CoversKosherBlockedSites(pattern));

    [Fact]
    public void KosherBlock_HardBlocksDefenseInDepthDomains_WhilePreservingLoginAndSafeStaticAssets()
    {
        var cfg = Presets.DefaultConfig();
        cfg.Packs.Add(new DomainPack
        {
            Name = "Personalizados",
            Enabled = true,
            Domains = { "googleapis.com", "gstatic.com", "googleusercontent.com", "youtube.com", "youtu.be", "googlevideo.com", "i.ytimg.com", "yt3.ggpht.com", "youtube-nocookie.com" }
        });

        string[] mustStayBlocked =
        {
            "youtubei.googleapis.com", "youtube.googleapis.com", "firebasestorage.googleapis.com",
            "tenor.googleapis.com", "encrypted-tbn0.gstatic.com", "t0.gstatic.com", "t1.gstatic.com",
            "t2.gstatic.com", "t3.gstatic.com", "play-lh.googleusercontent.com", "yt3.googleusercontent.com",
            "blogger.googleusercontent.com", "youtube.com", "www.youtube.com", "m.youtube.com",
            "youtu.be", "rr1---sn-abc.googlevideo.com", "i.ytimg.com", "yt3.ggpht.com", "youtube-nocookie.com"
        };
        foreach (var host in mustStayBlocked)
        {
            Assert.False(cfg.IsAllowed(host), $"'{host}' debería seguir bloqueado por kosher-block");
            Assert.True(Presets.IsKosherBlocked(host), host);
        }

        // Critico: NO bloquear login de prog.co.il / Google ni estaticos seguros
        foreach (var safe in new[] { "accounts.youtube.com", "ssl.gstatic.com", "www.gstatic.com", "fonts.gstatic.com" })
        {
            Assert.False(Presets.IsKosherBlocked(safe), safe);
            Assert.True(cfg.IsAllowed(safe), safe);
        }
    }

    [Theory]
    [InlineData("www.google.com", true)]
    [InlineData("gemini.google.com", true)]
    [InlineData("play.google.com", true)]
    [InlineData("www.youtube.com", true)]
    [InlineData("encrypted-tbn1.gstatic.com", true)]
    [InlineData("github.com", true)]
    [InlineData("api.github.com", true)]
    [InlineData("objects.githubusercontent.com", true)]
    [InlineData("mail.google.com", false)]
    [InlineData("algun-sitio-desconocido.com", false)]
    public void ExplainBlocked_HasNotesForKnownHosts(string host, bool hasNote)
        => Assert.Equal(hasNote, Presets.ExplainBlocked(host) is not null);
}
