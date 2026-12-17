using System;
using System.Collections.Generic;
using System.Linq;

namespace LockSuite.Core;

/// <summary>
/// Definicion de un paquete de fabrica (preset): sus dominios, su estado inicial y los
/// datos que muestra la interfaz (tarjeta "Permitir Gmail", etc.).
/// La configuracion en disco guarda solo id/nombre/estado/dominios; el resto vive aca.
/// </summary>
public sealed class PresetDefinition
{
    /// <summary>Identificador estable ("gmail", "google-drive", ...). No se traduce ni se cambia.</summary>
    public string Id { get; init; } = "";

    /// <summary>Nombre del paquete tal como se guarda en la config y se muestra en la lista.</summary>
    public string Name { get; init; } = "";

    /// <summary>True: paquete de bloqueo (sus dominios se bloquean aunque otro paquete los permita).</summary>
    public bool Blocks { get; init; }

    public IReadOnlyList<string> Domains { get; init; } = Array.Empty<string>();

    /// <summary>Estado en una instalacion nueva.</summary>
    public bool EnabledByDefault { get; init; } = true;

    /// <summary>Estado si el paquete aparece por primera vez en una config existente (actualizacion).</summary>
    public bool EnabledOnUpgrade { get; init; }

    /// <summary>Nombres con los que este paquete existia en versiones anteriores (configs sin id).</summary>
    public IReadOnlyList<string> LegacyNames { get; init; } = Array.Empty<string>();

    /// <summary>Dominios que tuvo en versiones anteriores y que se descartan a proposito al migrar.</summary>
    public IReadOnlyList<string> LegacyDomains { get; init; } = Array.Empty<string>();

    // ----- Datos para la interfaz -----

    /// <summary>True: se muestra como tarjeta con boton "Permitir X" en la vista Lista Blanca.</summary>
    public bool IsService { get; init; }
    public string Title { get; init; } = "";
    public string Icon { get; init; } = "";
    public string Description { get; init; } = "";
    /// <summary>Aviso corto: que queda afuera a proposito o que tener en cuenta.</summary>
    public string Notice { get; init; } = "";
    /// <summary>Direccion para el boton "Abrir" (entra directo al inicio de sesion si hace falta).</summary>
    public string OpenUrl { get; init; } = "";
}

/// <summary>Paquete de una version anterior que se reparte en varios paquetes nuevos.</summary>
public sealed class LegacySplit
{
    public LegacySplit(string legacyName, string[] targetIds, string[] legacyDomains)
    {
        LegacyName = legacyName;
        TargetIds = targetIds;
        LegacyDomains = legacyDomains;
    }

    public string LegacyName { get; }
    public IReadOnlyList<string> TargetIds { get; }
    /// <summary>Dominios del paquete viejo que se descartan (no se mueven a "Personalizados").</summary>
    public IReadOnlyList<string> LegacyDomains { get; }
}

/// <summary>
/// Paquetes de dominios de fabrica.
///
/// Sintaxis (ver <see cref="DomainMatcher"/>): "x.com" habilita x.com y TODOS sus subdominios;
/// "=x.com" solo el host exacto; "lh*.x.com" una sola etiqueta que empiece con "lh".
///
/// Criterio kosher de los paquetes de Google (analisis completo en docs/ANALISIS_DOMINIOS_SERVICIOS.md):
///   - NUNCA se habilita "google.com" entero: eso abre www.google.com (buscador), gemini.google.com,
///     news., books., play., etc. Se habilitan solo los hosts de cada app.
///   - Tampoco "googleapis.com", "gstatic.com" ni "googleusercontent.com" enteros: abririan
///     almacenamiento publico (storage.googleapis.com), la API de Gemini, miniaturas del buscador
///     de imagenes (encrypted-tbn*.gstatic.com), imagenes de YouTube/Play, etc.
///   - Las APIs internas de las apps viven en *.clients6.google.com y se habilitan juntas
///     (son muchas y cambian); las de IA (Gemini en Gmail/Docs) las corta el paquete de bloqueo
///     "Bloqueo fijo: buscador de Google y Gemini", que tiene prioridad sobre cualquier permiso.
///   - Cada paquete de Google incluye el inicio de sesion y los estaticos, asi cada boton funciona solo.
/// </summary>
public static class Presets
{
    public const string IdSystem = "system";
    public const string IdKosherBlock = "kosher-block";
    public const string IdGmail = "gmail";
    public const string IdGoogleChat = "google-chat";
    public const string IdGoogleDrive = "google-drive";
    public const string IdGoogleDocs = "google-docs";
    public const string IdGooglePhotos = "google-photos";
    public const string IdGoogleKeep = "google-keep";
    public const string IdGoogleCalendar = "google-calendar";
    public const string IdGoogleContacts = "google-contacts";
    public const string IdGoogleMeet = "google-meet";
    public const string IdGoogleTranslate = "google-translate";
    public const string IdZoom = "zoom";
    public const string IdSefaria = "sefaria";
    public const string IdHebrewBooks = "hebrewbooks";
    public const string IdAlHaTorah = "alhatorah";
    public const string IdKolHalashon = "kolhalashon";
    public const string IdOtzar = "otzar";
    public const string IdHebcal = "hebcal";
    public const string IdMyZmanim = "myzmanim";
    public const string IdProg = "prog";
    public const string IdMitmachim = "mitmachim";
    public const string IdKore = "kore";
    public const string IdJdn = "jdn";
    public const string IdEmess = "emess";
    public const string IdMercadoPago = "mercadopago";
    public const string IdArca = "arca";
    public const string IdMiArgentina = "mi-argentina";
    public const string IdWindowsUpdate = "windows-update";
    public const string IdWebCommons = "web-commons";
    public const string IdCaptcha = "captcha";
    public const string IdBrowserUpdates = "browser-updates";

    /// <summary>Paquete por defecto para los dominios que agrega el tutor.</summary>
    public const string CustomPackName = "Personalizados";

    // ------------------------------------------------------------------------------------
    // Dominios
    // ------------------------------------------------------------------------------------

    private static readonly string[] SystemDomains =
    {
        "time.windows.com",       // sincronizacion de hora
        "ntp.org",                // hora (fallback), cubre pool.ntp.org etc.
        "msftconnecttest.com",    // deteccion de conectividad de Windows y /redirect (cubre www.msftconnecttest.com)
        "msftncsi.com",           // deteccion de conectividad (cubre www.msftncsi.com, dns.msftncsi.com)
        // --- Validacion de certificados (OCSP / CRL / AIA de las CAs mas usadas) ---
        // Acotados a sus subdominios PKI para no habilitar sitios/foros publicos de las CAs.
        "ocsp.digicert.com",
        "crl3.digicert.com",
        "crl4.digicert.com",
        "cacerts.digicert.com",
        "ocsp.globalsign.com",
        "ocsp2.globalsign.com",
        "crl.globalsign.com",
        "secure.globalsign.com",
        "lencr.org",              // OCSP/CRL/intermedios de Let's Encrypt (o.lencr.org, c.lencr.org, x1.c.lencr.org)
        "amazontrust.com",        // OCSP/CRL de Amazon (certificados de sitios en AWS/CloudFront)
        "ocsp.sectigo.com",
        "crl.sectigo.com",
        "crt.sectigo.com",
        "ocsp.comodoca.com",
        "crl.comodoca.com",
        "crt.comodoca.com",
        "ocsp.usertrust.com",
        "crl.usertrust.com",
        "crt.usertrust.com",
        "ocsps.ssl.com",
        "crls.ssl.com",
        "cert.ssl.com",
        "repository.certum.pl",
        "crl.certum.pl",
        "ocsp-certum.com",        // OCSP de Certum (subca.ocsp-certum.com, ...)
        "apps.identrust.com",
        "ocsp.entrust.net",
        "crl.entrust.net",
        "aia.entrust.net",
        "status.geotrust.com",
        "crl.geotrust.com",
        "ocsp.thawte.com",
        "crl.thawte.com",
        "status.rapidssl.com",
        "ocsp.quovadisglobal.com",
        "crl.quovadisglobal.com",
        "trust.quovadisglobal.com",
        "crl.verisign.com",
        "ocsp.verisign.com",
        "ocsp.godaddy.com",       // GoDaddy: solo los hosts de PKI (no la tienda)
        "crl.godaddy.com",
        "certificates.godaddy.com",
        "ocsp.starfieldtech.com", // Starfield (GoDaddy)
        "crl.starfieldtech.com",
        "certificates.starfieldtech.com",
        "msocsp.com",             // PKI de Microsoft (ocsp.msocsp.com)
        "oneocsp.microsoft.com",  // OCSP de Microsoft (sitios en Azure con certificados de Microsoft)
        "crl.microsoft.com",      // CRL de Microsoft
        "mscrl.microsoft.com",    // CRL de Microsoft
        "ctldl.windowsupdate.com",// Actualizacion automatica de certificados RAIZ de Windows
        "pki.goog"                // Google Trust Services (otra CA de Cloudflare): ocsp.pki.goog, crl.pki.goog, c.pki.goog, i.pki.goog
    };

    /// <summary>
    /// Recursos de terceros que usan muchísimos sitios para verse bien: fuentes y CDNs de librerías
    /// (jQuery, Bootstrap, Font Awesome, cdnjs). Evita el caso 2.1 (páginas "rotas" sin estilo).
    /// A propósito NO se incluyen CDNs que sirven archivos arbitrarios de npm/GitHub
    /// (jsdelivr, unpkg): si un sitio puntual los necesita, el tutor los agrega desde
    /// "Bloqueados recientes". Ninguno de estos sirve contenido navegable por sí solo.
    /// </summary>
    private static readonly string[] WebCommonsDomains =
    {
        // Fuentes
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        // CDNs de librerías (curadas, no suben contenido de usuario arbitrario)
        "cdnjs.cloudflare.com",
        "ajax.googleapis.com",        // jQuery alojado por Google
        "code.jquery.com",
        "stackpath.bootstrapcdn.com",
        "maxcdn.bootstrapcdn.com",
        "use.fontawesome.com",
        "kit.fontawesome.com",
        "ka-f.fontawesome.com",
    };

    /// <summary>
    /// Verificación "no soy un robot" (captcha) de sitios permitidos: sin esto no se puede
    /// iniciar sesión ni enviar formularios en muchos sitios (caso 2.3).
    /// Nota: el reCAPTCHA clásico se sirve desde www.google.com, que está en el Bloqueo fijo
    /// (el buscador): ese reCAPTCHA NO va a funcionar. Cloudflare Turnstile, hCaptcha y el
    /// reCAPTCHA servido por recaptcha.net (dominio alternativo de Google) sí funcionan.
    /// </summary>
    private static readonly string[] CaptchaDomains =
    {
        "challenges.cloudflare.com",  // Cloudflare Turnstile
        "hcaptcha.com",               // hCaptcha (cubre newassets., imgs., api.)
        "recaptcha.net",              // reCAPTCHA por el dominio alternativo de Google
    };

    /// <summary>
    /// Actualizaciones de seguridad de Windows y firmas de Microsoft Defender (sesion 11).
    /// Sin esto, el equipo deja de recibir parches y el antivirus queda con firmas viejas
    /// (falla silenciosa: no se ve ningun error). Lista tomada de la documentacion oficial de
    /// Microsoft ("Configure and validate Microsoft Defender Antivirus network connections" y
    /// "Windows Update troubleshooting"). Son hosts de descarga/servicio, no contenido navegable.
    /// No incluye la Tienda de Microsoft, Bing, MSN ni Copilot (siguen bloqueados).
    /// </summary>
    private static readonly string[] WindowsUpdateDomains =
    {
        // Windows Update / Microsoft Update
        "update.microsoft.com",             // *.update.microsoft.com (fe2., sls., ...)
        "windowsupdate.microsoft.com",
        "windowsupdate.com",                // *.windowsupdate.com, download.windowsupdate.com (puerto 80)
        "delivery.mp.microsoft.com",        // *.delivery.mp.microsoft.com, *.dl.delivery.mp.microsoft.com, fe3cr.
        "dsp.mp.microsoft.com",             // Optimizacion de distribucion y tsfe.trafficshaping.dsp.mp.microsoft.com
        "emdl.ws.microsoft.com",
        "download.microsoft.com",
        // Microsoft Defender: firmas (security intelligence) y proteccion en la nube
        "definitionupdates.microsoft.com",
        "go.microsoft.com",                 // redireccionador usado por la descarga alternativa de firmas (puerto 80)
        "wdcp.microsoft.com",               // proteccion en la nube (MAPS)
        "wdcpalt.microsoft.com",
        "wd.microsoft.com",                 // *.wd.microsoft.com
        // SmartScreen (reputacion de programas descargados: sin esto Windows no puede verificarlos)
        "smartscreen.microsoft.com",
        "smartscreen-prod.microsoft.com",
        "checkappexec.microsoft.com",
        "urs.microsoft.com",
    };

    /// <summary>
    /// Actualizaciones de los navegadores y de SUS listas de certificados (sesion 11):
    ///   - Chrome actualiza su almacen de raices (Chrome Root Store) y su lista de revocados (CRLSet)
    ///     con el actualizador de componentes; Edge baja sus listas de revocacion desde edge.microsoft.com;
    ///     Firefox baja los certificados intermedios que le faltan a los sitios mal configurados
    ///     ("intermediate preloading") y su lista de revocados (CRLite) desde Remote Settings.
    ///   - Sin esto los navegadores quedan desactualizados (sin parches de seguridad) y, con el tiempo,
    ///     aparecen errores de certificado (raices nuevas que no conocen, SEC_ERROR_UNKNOWN_ISSUER en Firefox).
    /// Fuentes: "Allow list for Microsoft Edge endpoints" (Microsoft), ayuda de Chrome Enterprise (Google),
    /// blog de seguridad de Mozilla (intermediate preloading). No incluye tiendas de extensiones ni sitios.
    /// </summary>
    private static readonly string[] BrowserUpdateDomains =
    {
        // Microsoft Edge (las descargas van por *.dl.delivery.mp.microsoft.com: paquete de Windows Update)
        "msedge.api.cdp.microsoft.com",     // servicio de actualizacion de Edge
        "edge.microsoft.com",               // componentes de Edge: listas de revocacion, proteccion de rastreo
        // Google Chrome
        "tools.google.com",                 // Omaha: configuracion de actualizacion
        "update.googleapis.com",            // actualizador de Chrome y de sus componentes (Root Store, CRLSet)
        "dl.google.com",                    // descargas de Chrome
        "edgedl.me.gvt1.com",               // descargas de Chrome y componentes
        "clients2.google.com",              // API de extensiones de Chrome/Edge
        "clients2.googleusercontent.com",   // Descarga de paquetes CRX de extensiones
        // Mozilla Firefox
        "firefox.settings.services.mozilla.com",       // Remote Settings: intermedios, CRLite, revocaciones
        "firefox-settings-attachments.cdn.mozilla.net", // adjuntos de Remote Settings (certificados intermedios)
        "content-signature-2.cdn.mozilla.net",          // firmas de Remote Settings
        "aus5.mozilla.org",                             // chequeo de actualizaciones
        "download.mozilla.org",                         // descarga de actualizaciones (redirige al CDN)
        "download-installer.cdn.mozilla.net",
        "addons.mozilla.org",                           // catalogo de extensiones de Firefox
        "addons.cdn.mozilla.net",                       // CDN de paquetes XPI de extensiones
    };

    /// <summary>
    /// Inicio de sesion, cuenta y recursos comunes de las apps web de Google.
    /// Se repite dentro de cada paquete de Google para que cada boton funcione por si solo.
    /// </summary>
    private static readonly string[] GoogleCore =
    {
        // Inicio de sesion y cuenta
        "accounts.google.com",
        "accounts.google.com.ar",            // cookies de sesion por pais (Argentina)
        "accounts.google.co.il",             // cookies de sesion por pais (Israel)
        "accounts.youtube.com",              // SOLO el chequeo de sesion del login (iframe). NO habilita YouTube.
        "myaccount.google.com",              // "Administrar tu cuenta": contrasena, seguridad
        "gds.google.com",                    // pantallas despues del login ("confirma tu telefono de recuperacion")
        "policies.google.com",               // privacidad y condiciones (alta de cuenta)
        // Barra superior de Google: menu de la cuenta y "Cerrar sesion"
        "ogs.google.com",
        // Cargador de APIs y APIs internas de las apps. clients6.google.com incluye los
        // *-pa.clients6.google.com (contactos, notificaciones en tiempo real, etc.).
        // Los de IA los corta el paquete "Bloqueo fijo" (prioridad sobre esta lista).
        "apis.google.com",
        "clients1.google.com",
        "clients2.google.com",
        "clients3.google.com",
        "clients4.google.com",
        "clients5.google.com",
        "clients6.google.com",
        "www.googleapis.com",
        "content.googleapis.com",
        "oauth2.googleapis.com",
        "oauthaccountmanager.googleapis.com",
        // Archivos estaticos, iconos y fuentes
        "www.gstatic.com",
        "ssl.gstatic.com",
        "fonts.gstatic.com",
        "fonts.googleapis.com",
        // Fotos de perfil e imagenes alojadas por Google (lh3, lh4, lh5, lh6, lh7-rt, ...)
        "lh*.googleusercontent.com",
    };

    private static readonly string[] GmailDomains = Combine(GoogleCore, new[]
    {
        "mail.google.com",
        "gmail.com",                               // gmail.com -> mail.google.com (y imap./smtp. para programas de correo)
        "googlemail.com",
        "mail-attachment.google.com",
        "mail-attachment.googleusercontent.com",   // adjuntos: vista previa y descarga
        "ci*.googleusercontent.com",               // proxy de imagenes de los correos (ci3, ci4, ci5, ci6)
        "drive-thirdparty.googleusercontent.com",  // iconos de tipo de archivo
        "lh*.google.com",                          // miniaturas de adjuntos de Drive
        "client-channel.google.com",               // canal en tiempo real (y sus subdominios 0., 1., ...)
        "contacts.google.com",                     // contactos y tarjetas de contacto
        "calendar.google.com",                     // invitaciones y panel lateral
        "tasks.google.com",                        // panel lateral: Tareas
        "keep.google.com",                         // panel lateral: Keep
    });

    private static readonly string[] ChatDomains = Combine(GoogleCore, new[]
    {
        "chat.google.com",
        "chat.usercontent.google.com",             // descarga directa de adjuntos y videos de Chat
        "client-channel.google.com",               // canal en tiempo real
        "contacts.google.com",                     // tarjetas de contacto
        "ci*.googleusercontent.com",               // vistas previas de imagenes y enlaces
        "drive-thirdparty.googleusercontent.com",  // iconos de tipo de archivo de adjuntos
        "lh*.google.com",                          // miniaturas de adjuntos
        "video-downloads.googleusercontent.com",   // descarga directa de videos adjuntos
    });

    private static readonly string[] DriveDomains = Combine(GoogleCore, new[]
    {
        "drive.google.com",                        // incluye *.drive.google.com (reproduccion de videos de Drive)
        "drive.usercontent.google.com",            // descargas y exportaciones de Drive/Docs
        "docs.google.com",                         // Documentos, Hojas, Presentaciones, Formularios (incluye *.docs.google.com)
        "sheets.google.com",                       // atajos que redirigen a docs.google.com
        "slides.google.com",
        "forms.google.com",
        "spreadsheets.google.com",
        "drivefrontend-pa.googleapis.com",
        "drivelabels.googleapis.com",
        "fcmconnection.googleapis.com",            // "Drive para computadora"
        "signaler-pa.googleapis.com",              // "Drive para computadora"
        "drive-thirdparty.googleusercontent.com",  // iconos de tipo de archivo
        "*-docs.googleusercontent.com",            // exportaciones y descargas (doc-0s-1a-docs...)
        "*-apidata.googleusercontent.com",         // descargas por API
        "lh*.google.com",                          // miniaturas (lh3.google.com)
        "inputtools.google.com",                   // teclados y herramientas de escritura de Documentos
        "contacts.google.com",                     // tarjetas de contacto y dialogo "Compartir"
    });

    private static readonly string[] DocsDomains = Combine(GoogleCore, new[]
    {
        "docs.google.com",                         // Documentos, Hojas, Presentaciones, Formularios (incluye *.docs.google.com)
        "sheets.google.com",
        "slides.google.com",
        "forms.google.com",
        "spreadsheets.google.com",
        "drive.usercontent.google.com",            // exportaciones PDF/DOCX y descargas
        "drivefrontend-pa.googleapis.com",         // guardado y selector de archivos en Docs
        "drive-thirdparty.googleusercontent.com",  // iconos de tipo de archivo
        "*-docs.googleusercontent.com",            // exportaciones y descargas (doc-0s-1a-docs...)
        "*-apidata.googleusercontent.com",         // descargas por API
        "lh*.google.com",                          // miniaturas
        "inputtools.google.com",                   // teclados y herramientas de escritura
        "contacts.google.com",                     // dialogo "Compartir"
    });

    private static readonly string[] PhotosDomains = Combine(GoogleCore, new[]
    {
        "photos.google.com",
        "photos.app.goo.gl",                       // enlaces para compartir albumes
        "fife.usercontent.google.com",             // imagenes de Fotos (photos.fife.usercontent.google.com)
        "photosdata-pa.googleapis.com",
        "photos.googleapis.com",
        "photosfirstparty-pa.googleapis.com",
        "photoslibrary.googleapis.com",
        "video-downloads.googleusercontent.com",   // descarga de videos
        "ap*.googleusercontent.com",               // descargas de albumes y media (ap2.googleusercontent.com)
        "lh*.google.com",                          // miniaturas
    });

    private static readonly string[] KeepDomains = Combine(GoogleCore, new[]
    {
        "keep.google.com",
        "notes-pa.googleapis.com",                 // API de notas de Google Keep
        "content-keep.googleapis.com",             // adjuntos y contenido de notas
        "client-channel.google.com",               // sincronizacion en tiempo real
        "contacts.google.com",                     // colaboradores al compartir notas
        "lh*.google.com",                          // miniaturas y dibujos
    });

    private static readonly string[] CalendarDomains = Combine(GoogleCore, new[]
    {
        "calendar.google.com",
        "calendar-pa.googleapis.com",              // API de eventos de Calendar
        "calendarsync-pa.googleapis.com",          // sincronizacion de calendarios
        "tasks.google.com",                        // panel lateral de Tareas
        "tasks-pa.googleapis.com",
        "contacts.google.com",                     // autocompletado de invitados
        "client-channel.google.com",               // actualizaciones en tiempo real
        "lh*.google.com",                          // avatar y miniaturas
    });

    private static readonly string[] ContactsDomains = Combine(GoogleCore, new[]
    {
        "contacts.google.com",
        "contacts.googleapis.com",
        "people.googleapis.com",                   // API de Contactos / People
        "lh*.google.com",                          // fotos de contacto
    });

    private static readonly string[] MeetDomains = Combine(GoogleCore, new[]
    {
        "meet.google.com",                         // app web de Meet y stream.meet.google.com
        "meetings.googleapis.com",                 // API de reuniones
        "meet.turns.goog",                         // relays TURN/WebRTC (cuentas personales)
        "workspace.turns.goog",                    // relays TURN/WebRTC (Google Workspace)
        "stun*.l.google.com",                      // STUN para WebRTC (stun, stun1..4)
        "client-channel.google.com",               // senalizacion en tiempo real
        "calendar.google.com",                     // reuniones programadas en la portada de Meet
        "contacts.google.com",                     // invitar participantes
    });

    private static readonly string[] TranslateDomains = Combine(GoogleCore, new[]
    {
        "translate.google.com",                    // texto, diccionario y audio TTS
        "translate.googleapis.com",                // API auxiliar y traduccion de documentos
        "translate-pa.googleapis.com",
        "lh*.google.com",                          // avatar de cuenta
    });

    /// <summary>
    /// Bloqueo fijo (prioridad sobre la lista blanca): buscador de Google y asistentes de IA.
    /// Protege aunque un paquete (o el tutor, por error) habilite algo mas amplio como "google.com".
    /// </summary>
    private static readonly string[] KosherBlockDomains =
    {
        // Buscador de Google y sus variantes
        "=google.com",
        "www.google.com",
        "ipv4.google.com",
        "ipv6.google.com",
        "encrypted.google.com",
        "images.google.com",
        "lens.google.com",
        "news.google.com",
        "books.google.com",
        "=google.com.ar",
        "www.google.com.ar",
        "=google.co.il",
        "www.google.co.il",
        "cse.google.com",
        "search.google.com",
        "m.google.com",
        "scholar.google.com",
        "videos.google.com",
        "shopping.google.com",
        "translate.goog",                          // proxy web de Google Traductor (*.translate.goog)
        "translate.googleusercontent.com",         // proxy web heredado de Google Traductor
        "colab.research.google.com",
        "webcache.googleusercontent.com",
        "play.google.com",
        "maps.google.com",
        "script.google.com",
        "sites.google.com",
        "storage.googleapis.com",
        // Mercado Play (streaming de peliculas/series dentro de Mercado Libre)
        "play.mercadolibre.com.ar",
        "play.mercadolibre.com",
        // Gemini y otras IA de Google
        "gemini.google.com",
        "bard.google.com",
        "gemini.google",
        "aistudio.google.com",
        "notebooklm.google.com",
        "notebooklm.google",
        "labs.google",
        "labs.google.com",
        "assistant.google.com",
        "jules.google.com",
        "opal.withgoogle.com",
        "gemini.gstatic.com",
        "generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
        "*-aiplatform.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "robinfrontend-pa.clients6.google.com",
        "geminiweb-pa.googleapis.com",
        "geminiweb-pa.clients6.google.com",        // cliente web de Gemini
        "opa-pa.googleapis.com",
        "opa-pa.clients6.google.com",
        "aisandbox-pa.googleapis.com",
        "alkalicore-pa.googleapis.com",
        "alkalicore-pa.clients6.google.com",       // Google AI Studio
        "alkalimakersuite-pa.clients6.google.com",
        "appsgenaiserver-pa.clients6.google.com",  // Gemini dentro de Gmail, Documentos y Drive
        // Promociones de otros productos de Google dentro de las apps ("Proba Gemini", etc.)
        "ogads-pa.clients6.google.com",
        // Defensa en profundidad: YouTube, storage público, GIFs y miniaturas de búsqueda
        // (SIN bloquear accounts.youtube.com, ssl.gstatic.com, www.gstatic.com ni fonts.gstatic.com)
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "firebasestorage.googleapis.com",
        "tenor.googleapis.com",
        "encrypted-tbn*.gstatic.com",
        "t0.gstatic.com",
        "t1.gstatic.com",
        "t2.gstatic.com",
        "t3.gstatic.com",
        "play-lh.googleusercontent.com",
        "yt3.googleusercontent.com",
        "blogger.googleusercontent.com",
        "=youtube.com",
        "www.youtube.com",
        "m.youtube.com",
        "youtu.be",
        "googlevideo.com",
        "i.ytimg.com",
        "yt3.ggpht.com",
        "youtube-nocookie.com",
    };

    private static readonly string[] ProgDomains =
    {
        "prog.co.il",                                      // www., s3. (imagenes y avisos propios), amember.
        "prod-progsite-s3.s3.eu-central-1.wasabisys.com",  // archivos del sitio (bucket propio)
        "s3.eu-central-003.backblazeb2.com",               // imagenes de secciones (bucket "prog-www")
        "challenges.cloudflare.com",                       // verificacion "Un momento..." de Cloudflare
        "recaptcha.net",                                   // verificacion en el formulario de registro
        "code.jquery.com",                                 // jQuery: sin esto el sitio no funciona
        "cdnjs.cloudflare.com",                            // carruseles (Swiper, OwlCarousel)
        "cdn.jsdelivr.net",                                // estilos de carrusel y calendario hebreo
        "www.hebcal.com",                                  // fecha hebrea y zmanim
        "cdn.userway.org",                                 // boton de accesibilidad
        "api.userway.org",
        // "Ingresar con Google"
        "accounts.google.com",
        "accounts.youtube.com",
        "ssl.gstatic.com",
        "www.gstatic.com",
        "fonts.gstatic.com",
    };

    private static readonly string[] MitmachimDomains =
    {
        "mitmachim.top",
        "fonts.googleapis.com",                            // fuentes hebreas (Assistant, Arimo)
        "fonts.gstatic.com",
        // "Ingresar con Google"
        "accounts.google.com",
        "accounts.youtube.com",
        "ssl.gstatic.com",
        "www.gstatic.com",
    };

    private static readonly string[] ZoomDomains =
    {
        "zoom.us",                                 // app.zoom.us, us02web., st1., media WebRTC (NO incluye www.zoom.com)
        "zoomapp.cloud",                           // validacion de certificados y servicios de la app
        "hcaptcha.com",                            // verificacion al iniciar sesion
        "challenges.cloudflare.com",
    };

    private static readonly string[] SefariaDomains =
    {
        "=sefaria.org",                            // raiz y www (excluye chat.sefaria.org IA y trackers)
        "www.sefaria.org",
        "=sefaria.org.il",
        "www.sefaria.org.il",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "use.typekit.net",                         // fuentes hebreas de Sefaria
        "p.typekit.net",
        "www.gstatic.com",
    };

    private static readonly string[] HebrewBooksDomains =
    {
        "hebrewbooks.org",                         // sitio principal, beta. (visor PDF/miniaturas) y download. (PDFs)
    };

    private static readonly string[] AlHaTorahDomains =
    {
        "alhatorah.org",                           // portal, mg. (Mikraot Gedolot), users. y comentarios
    };

    private static readonly string[] KolHalashonDomains =
    {
        "kolhalashon.com",                         // www., www2. y media-cdn.kolhalashon.com (audio/video de shiurim)
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "js.nagich.co.il",                         // boton de accesibilidad usado por el sitio
    };

    private static readonly string[] OtzarDomains =
    {
        "otzar.org",                               // tablet.otzar.org, www.otzar.org y servidores de escaneos/API
    };

    private static readonly string[] HebcalDomains =
    {
        "hebcal.com",                              // calendario hebreo, zmanim y parasha (excluye publicidad Google)
        "fonts.gstatic.com",
        "cdn.jsdelivr.net",
    };

    private static readonly string[] MyZmanimDomains =
    {
        "myzmanim.com",                            // horarios halajicos por ciudad
        "fonts.googleapis.com",
        "fonts.gstatic.com",
    };

    private static readonly string[] KoreDomains =
    {
        "=kore.co.il",                                     // raiz (excluye ads., ext. y lp.kore.co.il)
        "www.kore.co.il",                                  // noticias, estilos y reproductor VideoJS propio
        "media.kore.co.il",                                // fotos de articulos y miniaturas
        "video.kore.co.il",                                // miniaturas y videos propios
        "colbass.com",                                     // reproductor de audio de notas ("Escuchar articulo")
        "cdn.plyr.io",                                     // iconos del reproductor multimedia Plyr
        "cdn.jsdelivr.net",                                // libreria dayjs usada por el sitio
        "challenges.cloudflare.com",                       // verificacion de Cloudflare si aparece
    };

    private static readonly string[] JdnDomains =
    {
        "=jdn.co.il",                                      // raiz y www (excluye advertising.jdn.co.il y redes)
        "www.jdn.co.il",                                   // noticias y fotos propias (/wp-content/uploads)
        "cdn.jsdelivr.net",                                // scripts de interfaz
        "challenges.cloudflare.com",                       // verificacion de Cloudflare si aparece
    };

    private static readonly string[] EmessDomains =
    {
        "=emess.co.il",                                    // raiz del portal Emess / Kol Jai (אמס)
        "www.emess.co.il",                                 // noticias, estilos Nuxt, imagenes y adjuntos propios
        "media.emess.co.il",                               // archivos multimedia propios (/storage/)
        "media.kcm.fm",                                    // videos HLS (.m3u8) y audios VOD del sitio
        "live.kcm.fm",                                     // streams en vivo (/live/)
        "=kcm.fm",                                         // miniaturas de programas (kcm.fm/upload/pictures/...) sin abrir www.kcm.fm
        "challenges.cloudflare.com",                       // verificacion de Cloudflare si aparece
    };

    private static readonly string[] MercadoPagoDomains =
    {
        "mercadopago.com.ar",
        "mercadopago.com",
        "=www.mercadolibre.com",  // SOLO selector/login unificado (/jms/mla/lgz/login, sin fotos); NO abre mercadolibre.com.ar
        "api.mercadolibre.com",   // API usada por la portada y checkout de Mercado Pago
        "mlstatic.com"            // estaticos/CDN de Mercado Pago
    };

    private static readonly string[] ArcaDomains =
    {
        // Solo portales de Clave Fiscal y servicios (NO incluye www.arca.gob.ar ni www.afip.gob.ar con banners)
        "auth.afip.gob.ar",
        "auth.arca.gob.ar",
        "serviciosweb.afip.gob.ar",
        "serviciosweb2.afip.gob.ar",
        "servicioscf.afip.gob.ar",
        "serviciosjava.afip.gob.ar",
        "serviciosjava2.afip.gob.ar",
        "portalcf.cloud.afip.gob.ar",
        "portalcf.cloud.arca.gob.ar",
        "fe.afip.gob.ar",
        "monotributo.afip.gob.ar",
        "servicios1.afip.gob.ar",
        "seti.afip.gob.ar",
        "servicios.arca.gob.ar",
    };

    private static readonly string[] MiArgentinaDomains =
    {
        // Solo login y perfil de tramites (NO incluye www.argentina.gob.ar con noticias ni fotos institucionales)
        "mi.argentina.gob.ar",
        "id.argentina.gob.ar",
        "api.argentina.gob.ar",
        "cdn.argentina.gob.ar",
        "mapa-ign.argentina.gob.ar",
    };

    // ------------------------------------------------------------------------------------
    // Catalogo (el orden es el de una instalacion nueva y el de las tarjetas de la interfaz)
    // ------------------------------------------------------------------------------------

    public static IReadOnlyList<PresetDefinition> Catalog { get; } = new[]
    {
        new PresetDefinition
        {
            Id = IdSystem,
            Name = "Esenciales del sistema",
            Domains = SystemDomains,
            EnabledByDefault = true,
            EnabledOnUpgrade = true,
            LegacyNames = new[] { "Esenciales del sistema" },
            LegacyDomains = new[]
            {
                "*.ntp.org", "*.digicert.com", "*.verisign.com", "ocsp.pki.goog", "*.globalsign.com",
                "*.letsencrypt.org", "*.int-x3.letsencrypt.org", "objects.githubusercontent.com",
                "raw.githubusercontent.com",
                "api.github.com", "github.com", "githubusercontent.com", "letsencrypt.org",
                "digicert.com", "verisign.com", "globalsign.com", "sectigo.com", "usertrust.com",
                "comodoca.com", "identrust.com", "entrust.net", "geotrust.com", "thawte.com",
                "rapidssl.com", "quovadisglobal.com", "ssl.com", "certum.pl"
            },
            Title = "Esenciales del sistema",
            Icon = "⚙️",
            Description = "Hora, validación de certificados (OCSP/CRL) y conectividad de Windows. Las actualizaciones de LockSuite se descargan aparte sin abrir GitHub."
        },
        new PresetDefinition
        {
            Id = IdKosherBlock,
            Name = "Bloqueo fijo: buscador de Google y Gemini",
            Blocks = true,
            Domains = KosherBlockDomains,
            EnabledByDefault = true,
            EnabledOnUpgrade = true,
            LegacyDomains = new[] { "translate.google.com" },
            Title = "Bloqueo fijo: buscador de Google y Gemini",
            Icon = "🚫",
            Description = "Mantiene bloqueados el buscador de Google, Gemini, el proxy web de Traductor (*.translate.goog) y Mercado Play aunque se permitan otros servicios."
        },
        new PresetDefinition
        {
            Id = IdWindowsUpdate,
            Name = "Actualizaciones de Windows y Defender",
            Domains = WindowsUpdateDomains,
            EnabledByDefault = true,
            EnabledOnUpgrade = true,
            Title = "Actualizaciones de Windows y Defender",
            Icon = "🛡️",
            Description = "Parches de seguridad de Windows, firmas del antivirus Microsoft Defender y SmartScreen. No incluye la Tienda, Bing, MSN ni Copilot."
        },
        new PresetDefinition
        {
            Id = IdBrowserUpdates,
            Name = "Actualizaciones de navegadores y sus certificados",
            Domains = BrowserUpdateDomains,
            EnabledByDefault = true,
            EnabledOnUpgrade = true,
            Title = "Actualizaciones de navegadores",
            Icon = "🔐",
            Description = "Chrome, Edge y Firefox: parches de seguridad y sus listas de certificados (raíces, intermedios y revocados). Evita errores de certificado con el tiempo."
        },
        new PresetDefinition
        {
            Id = IdGmail,
            Name = "Gmail",
            Domains = GmailDomains,
            LegacyDomains = new[] { "usercontent.google.com" },
            IsService = true,
            Title = "Gmail",
            Icon = "✉️",
            Description = "Correo, adjuntos, contactos y el panel lateral (Calendario, Tareas, Keep).",
            Notice = "Las imágenes de los correos se ven por el proxy de Gmail. Para previsualizar adjuntos de Office, permití también Google Drive.",
            OpenUrl = "https://mail.google.com/mail/"
        },
        new PresetDefinition
        {
            Id = IdGoogleChat,
            Name = "Google Chat",
            Domains = ChatDomains,
            LegacyDomains = new[] { "usercontent.google.com" },
            IsService = true,
            Title = "Google Chat",
            Icon = "💬",
            Description = "Mensajes y espacios de Google Chat (chat.google.com).",
            Notice = "Sin GIFs animados (Tenor) ni videollamadas (Meet). Si un video no reproduce en vista previa por usar el reproductor de YouTube, se puede descargar directo. El chat dentro de Gmail necesita también el botón de Gmail.",
            OpenUrl = "https://chat.google.com/u/0/"
        },
        new PresetDefinition
        {
            Id = IdGoogleDrive,
            Name = "Google Drive",
            Domains = DriveDomains,
            LegacyDomains = new[] { "usercontent.google.com" },
            IsService = true,
            Title = "Google Drive",
            Icon = "📁",
            Description = "Drive, Documentos, Hojas de cálculo, Presentaciones y Formularios.",
            Notice = "Permite ver todo lo que le compartan. Si un video no se reproduce en la vista previa, se puede descargar. Las funciones de búsqueda web dentro de Documentos o Hojas siguen bloqueadas si requieren buscador o sitios externos.",
            OpenUrl = "https://drive.google.com/drive/my-drive"
        },
        new PresetDefinition
        {
            Id = IdGoogleDocs,
            Name = "Google Docs",
            Domains = DocsDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Google Docs",
            Icon = "📄",
            Description = "Documentos, Hojas de cálculo, Presentaciones y Formularios sin abrir todo Drive.",
            Notice = "Las miniaturas de «Insertar imagen → Buscar en la web» y Gemini en Docs siguen bloqueados a propósito.",
            OpenUrl = "https://docs.google.com/document/u/0/"
        },
        new PresetDefinition
        {
            Id = IdGooglePhotos,
            Name = "Google Fotos",
            Domains = PhotosDomains,
            LegacyDomains = new[] { "usercontent.google.com" },
            IsService = true,
            Title = "Google Fotos",
            Icon = "🖼️",
            Description = "Fotos y álbumes de Google Fotos.",
            Notice = "Permite ver todo lo que le compartan. Sin mapas ni búsqueda con Lens. Sin sesión iniciada, entrá con «Abrir» para evitar la redirección a www.google.com.",
            OpenUrl = "https://photos.google.com/login"
        },
        new PresetDefinition
        {
            Id = IdGoogleKeep,
            Name = "Google Keep",
            Domains = KeepDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Google Keep",
            Icon = "📝",
            Description = "Notas, listas y recordatorios de Google Keep (keep.google.com).",
            OpenUrl = "https://keep.google.com/u/0/"
        },
        new PresetDefinition
        {
            Id = IdGoogleCalendar,
            Name = "Google Calendar",
            Domains = CalendarDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Google Calendar",
            Icon = "📅",
            Description = "Agenda, recordatorios y tareas de Google Calendar.",
            OpenUrl = "https://calendar.google.com/calendar/u/0/r"
        },
        new PresetDefinition
        {
            Id = IdGoogleContacts,
            Name = "Google Contacts",
            Domains = ContactsDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Google Contacts",
            Icon = "👤",
            Description = "Libreta de contactos de Google (contacts.google.com).",
            OpenUrl = "https://contacts.google.com/u/0/"
        },
        new PresetDefinition
        {
            Id = IdGoogleMeet,
            Name = "Google Meet",
            Domains = MeetDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Google Meet",
            Icon = "🎥",
            Description = "Videollamadas y reuniones en Google Meet.",
            Notice = "Sin sesión iniciada entrá con «Abrir» (meet.google.com/landing), porque meet.google.com redirige a workspace.google.com (bloqueado).",
            OpenUrl = "https://meet.google.com/landing"
        },
        new PresetDefinition
        {
            Id = IdGoogleTranslate,
            Name = "Google Traductor",
            Domains = TranslateDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Google Traductor",
            Icon = "🌐",
            Description = "Traductor de texto, diccionario y audio de Google (translate.google.com).",
            Notice = "La pestaña «Sitios web» (*.translate.goog) sigue bloqueada a propósito para que no funcione como proxy.",
            OpenUrl = "https://translate.google.com/"
        },
        new PresetDefinition
        {
            Id = IdZoom,
            Name = "Zoom",
            Domains = ZoomDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Zoom",
            Icon = "📹",
            Description = "Videollamadas y clases por Zoom (app de escritorio y cliente web app.zoom.us).",
            Notice = "Entrá con «Abrir» (app.zoom.us/wc) o desde la app de Zoom; la portada publicitaria www.zoom.com queda bloqueada a propósito.",
            OpenUrl = "https://app.zoom.us/wc"
        },
        new PresetDefinition
        {
            Id = IdSefaria,
            Name = "Sefaria",
            Domains = SefariaDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Sefaria",
            Icon = "📖",
            Description = "Biblioteca de Torá, Talmud, Halajá y comentarios (100% texto).",
            Notice = "Sin asistente de IA (chat.sefaria.org) ni rastreadores.",
            OpenUrl = "https://www.sefaria.org/texts"
        },
        new PresetDefinition
        {
            Id = IdHebrewBooks,
            Name = "HebrewBooks",
            Domains = HebrewBooksDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "HebrewBooks",
            Icon = "📚",
            Description = "Biblioteca gratuita de sefarim en PDF (visor online y descargas).",
            OpenUrl = "https://hebrewbooks.org/"
        },
        new PresetDefinition
        {
            Id = IdAlHaTorah,
            Name = "AlHaTorah",
            Domains = AlHaTorahDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "AlHaTorah",
            Icon = "📜",
            Description = "Mikraot Gedolot, mefarshim y concordancia (solo texto).",
            OpenUrl = "https://alhatorah.org/"
        },
        new PresetDefinition
        {
            Id = IdKolHalashon,
            Name = "Kol Halashon",
            Domains = KolHalashonDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Kol Halashon",
            Icon = "🎧",
            Description = "Shiurim de Torá en audio y video (kolhalashon.com).",
            OpenUrl = "https://www.kolhalashon.com/"
        },
        new PresetDefinition
        {
            Id = IdOtzar,
            Name = "Otzar HaHochma",
            Domains = OtzarDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Otzar HaHochma",
            Icon = "🏛️",
            Description = "Biblioteca digital Otzar HaHochma Online (tablet.otzar.org).",
            OpenUrl = "https://tablet.otzar.org/"
        },
        new PresetDefinition
        {
            Id = IdHebcal,
            Name = "Hebcal",
            Domains = HebcalDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Hebcal",
            Icon = "🗓️",
            Description = "Calendario hebreo, parashá y zmanim (cero fotos, sin publicidad).",
            OpenUrl = "https://www.hebcal.com/"
        },
        new PresetDefinition
        {
            Id = IdMyZmanim,
            Name = "MyZmanim",
            Domains = MyZmanimDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "MyZmanim",
            Icon = "🌅",
            Description = "Horarios halájicos exactos por ciudad (cero fotos).",
            OpenUrl = "https://www.myzmanim.com/"
        },
        new PresetDefinition
        {
            Id = IdProg,
            Name = "prog.co.il",
            Domains = ProgDomains,
            IsService = true,
            Title = "prog.co.il",
            Icon = "🗨️",
            Description = "Foro y comunidad Prog, con sus imágenes y la verificación de Cloudflare.",
            Notice = "Sin publicidad ni estadísticas de terceros, ni videos de YouTube incrustados.",
            OpenUrl = "https://www.prog.co.il/"
        },
        new PresetDefinition
        {
            Id = IdMitmachim,
            Name = "mitmachim.top",
            Domains = MitmachimDomains,
            IsService = true,
            Title = "mitmachim.top",
            Icon = "💻",
            Description = "Foro Mitmachim Top, con sus fuentes hebreas.",
            Notice = "Crear una cuenta nueva usa reCAPTCHA de www.google.com (bloqueado): registrarse con «Ingresar con Google» o desde otro equipo. Entrar con una cuenta existente funciona.",
            OpenUrl = "https://mitmachim.top/"
        },
        new PresetDefinition
        {
            Id = IdKore,
            Name = "kore.co.il",
            Domains = KoreDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "kore.co.il",
            Icon = "📰",
            Description = "Noticias haredíes Kol Rega (kore.co.il), con sus fotos y audio de notas.",
            Notice = "Sin redes de publicidad (Clicka/Wizzo) ni seguimiento.",
            OpenUrl = "https://www.kore.co.il/"
        },
        new PresetDefinition
        {
            Id = IdJdn,
            Name = "jdn.co.il",
            Domains = JdnDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "jdn.co.il",
            Icon = "🗞️",
            Description = "Noticias haredíes JDN (jdn.co.il), con sus fotos propias.",
            Notice = "Sin redes de publicidad (advertising.jdn.co.il / Clicka) ni incrustados de redes sociales.",
            OpenUrl = "https://www.jdn.co.il/"
        },
        new PresetDefinition
        {
            Id = IdEmess,
            Name = "Emess (אמס)",
            Domains = EmessDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "אמס — Emess",
            Icon = "📻",
            Description = "Portal haredí de noticias, radio en vivo y videos Emess / Kol Jai (emess.co.il).",
            Notice = "Sin redes de publicidad (Clicka/Adswizz), estadísticas (Clarity/Cloudflare Insights) ni incrustados de YouTube o redes sociales.",
            OpenUrl = "https://www.emess.co.il/"
        },
        new PresetDefinition
        {
            Id = IdWebCommons,
            Name = "Recursos web comunes (fuentes y librerías)",
            Domains = WebCommonsDomains,
            EnabledByDefault = true,
            EnabledOnUpgrade = true,
            Title = "Recursos web comunes",
            Icon = "🧩",
            Description = "Fuentes y librerías que usan muchísimos sitios para verse bien (Google Fonts, cdnjs, jQuery, Bootstrap, Font Awesome). No sirven contenido por sí solos."
        },
        new PresetDefinition
        {
            Id = IdCaptcha,
            Name = "Verificación «no soy un robot»",
            Domains = CaptchaDomains,
            EnabledByDefault = true,
            EnabledOnUpgrade = true,
            Title = "Verificación «no soy un robot»",
            Icon = "✅",
            Description = "Cloudflare Turnstile, hCaptcha y reCAPTCHA (por recaptcha.net), para poder iniciar sesión o enviar formularios en sitios permitidos. El reCAPTCHA servido desde www.google.com sigue bloqueado (es el buscador)."
        },
        new PresetDefinition
        {
            Id = IdMercadoPago,
            Name = "Mercado Pago",
            Domains = MercadoPagoDomains,
            EnabledOnUpgrade = true,
            LegacyNames = new[] { "Mercado Pago" },
            LegacyDomains = new[]
            {
                "*.mercadopago.com.ar", "*.mercadolibre.com.ar", "*.mlstatic.com", "*.mercadopago.com",
                "mercadolibre.com.ar", "www.mercadolibre.com"
            },
            IsService = true,
            Title = "Mercado Pago",
            Icon = "💳",
            Description = "Pagos y cuenta de Mercado Pago (Argentina), sin abrir Mercado Libre.",
            Notice = "Mercado Libre (mercadolibre.com.ar) y Mercado Play quedan cerrados a propósito; solo se permite el endpoint de inicio de sesión (=www.mercadolibre.com) y API.",
            OpenUrl = "https://www.mercadopago.com.ar/"
        },
        new PresetDefinition
        {
            Id = IdArca,
            Name = "ARCA (Clave Fiscal)",
            Domains = ArcaDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "ARCA (Clave Fiscal)",
            Icon = "🧾",
            Description = "Ingreso con Clave Fiscal, monotributo y facturación electrónica (ARCA/AFIP).",
            Notice = "No abre la portada de noticias www.arca.gob.ar (para evitar banners con fotos). Si algún servicio específico falta, el tutor puede verlo en «Bloqueados recientes».",
            OpenUrl = "https://auth.afip.gob.ar/contribuyente_/login.xhtml"
        },
        new PresetDefinition
        {
            Id = IdMiArgentina,
            Name = "Mi Argentina (trámites)",
            Domains = MiArgentinaDomains,
            EnabledByDefault = false,
            EnabledOnUpgrade = false,
            IsService = true,
            Title = "Mi Argentina",
            Icon = "🪪",
            Description = "Portal personal de trámites y credenciales digitales (mi.argentina.gob.ar).",
            Notice = "No abre www.argentina.gob.ar (portada estatal con noticias y fotos de personas): solo el login y el panel personal.",
            OpenUrl = "https://mi.argentina.gob.ar/"
        },
    };

    /// <summary>
    /// Paquetes de versiones anteriores (sin id) que se reparten en los paquetes nuevos.
    /// Los paquetes nuevos heredan el estado (habilitado/deshabilitado) del viejo.
    /// </summary>
    public static IReadOnlyList<LegacySplit> LegacySplits { get; } = new[]
    {
        new LegacySplit(
            "Google (Gmail, Chat, Drive, Fotos)",
            new[] { IdGmail, IdGoogleChat, IdGoogleDrive, IdGooglePhotos },
            // Se descartan a proposito: abrian el buscador (google.com, google.com.ar), Gemini, etc.
            new[]
            {
                "google.com", "*.google.com", "googleapis.com", "*.googleapis.com", "gstatic.com", "*.gstatic.com",
                "googleusercontent.com", "*.googleusercontent.com", "google.com.ar", "googlemail.com", "*.googlemail.com"
            }),
        new LegacySplit(
            "Sitios de la comunidad",
            new[] { IdProg, IdMitmachim },
            new[] { "mitmachim.top", "*.mitmachim.top", "prog.co.il", "*.prog.co.il" }),
    };

    private static readonly string[] BroadKosherForbiddenProbes =
    {
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "rr1.googlevideo.com",
        "encrypted-tbn0.gstatic.com",
        "youtubei.googleapis.com",
        "play-lh.googleusercontent.com",
        "translate.goog",
        "example-com.translate.goog",
        "play.google.com",
        "aistudio.google.com",
        "notebooklm.google.com"
    };

    /// <summary>
    /// Hosts que el bloqueo fijo protege; sirven para avisarle al tutor si un patron que
    /// quiere agregar los abarcaria (p. ej. "google.com").
    /// </summary>
    public static IReadOnlyList<string> KosherProbeHosts { get; } = BuildKosherProbeHosts();

    private static string[] BuildKosherProbeHosts()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();

        void AddProbe(string? host)
        {
            var h = DomainMatcher.Normalize(host);
            if (h.Length > 0 && seen.Add(h))
            {
                list.Add(h);
            }
        }

        foreach (var h in new[]
        {
            "google.com", "www.google.com", "gemini.google.com", "www.google.com.ar", "www.google.co.il",
            "appsgenaiserver-pa.clients6.google.com"
        })
        {
            AddProbe(h);
        }

        foreach (var pattern in KosherBlockDomains)
        {
            AddProbe(ToConcreteProbeHost(pattern));
        }

        foreach (var broad in BroadKosherForbiddenProbes)
        {
            AddProbe(broad);
        }

        return list.ToArray();
    }

    private static string? ToConcreteProbeHost(string pattern)
    {
        var p = DomainMatcher.Normalize(pattern);
        if (p.Length == 0) return null;
        if (p.StartsWith("=", StringComparison.Ordinal)) p = p[1..];
        else if (p.StartsWith("*.", StringComparison.Ordinal)) p = "probe." + p[2..];
        else if (p.StartsWith(".", StringComparison.Ordinal)) p = p[1..];

        if (p.IndexOf('*') >= 0)
        {
            p = p.Replace("*", "0", StringComparison.Ordinal);
        }
        return p.Length > 0 ? p : null;
    }

    // Notas para "Bloqueados recientes": ayudan al tutor a no habilitar lo que no hace falta.
    private static readonly (string Pattern, string Note)[] BlockedNotes =
    {
        ("play.google.com", "Google Play (tienda) y estadísticas de uso: no hace falta para Gmail, Drive, Chat ni Fotos."),
        ("mail-ads.google.com", "Publicidad de Gmail: no hace falta."),
        ("csp.withgoogle.com", "Reportes técnicos de Google: no hace falta."),
        ("workspace.google.com", "Página publicitaria de Google: para entrar usá los botones «Abrir» de Lista Blanca."),
        ("support.google.com", "Centro de ayuda y foros de Google: no hace falta."),
        ("meet.google.com", "Videollamadas (Meet): si las necesitás, activá la tarjeta «Google Meet» en Lista Blanca."),
        ("translate.google.com", "Google Traductor: si lo necesitás, activá la tarjeta «Google Traductor» en Lista Blanca (mantiene bloqueado el proxy web *.translate.goog)."),
        ("clicka1.co.il", "Publicidad de kore.co.il (Clicka): no hace falta."),
        ("ads.kore.co.il", "Publicidad de kore.co.il: no hace falta."),
        ("ext.kore.co.il", "Seguimiento de kore.co.il: no hace falta."),
        ("wizzo.media", "Seguimiento de kore.co.il (Wizzo): no hace falta."),
        ("wizzo.co.il", "Promociones/seguimiento de kore.co.il (Wizzo): no hace falta."),
        ("ramzi.co.il", "Seguimiento en kore.co.il: no hace falta."),
        ("advertising.jdn.co.il", "Publicidad de jdn.co.il: no hace falta."),
        ("mercadolibre.com.ar", "Mercado Libre (marketplace con fotos de productos): cerrado a propósito. Mercado Pago funciona sin abrir Mercado Libre."),
        ("www.zoom.com", "Portada publicitaria de Zoom (con muchas fotos): no hace falta. Usá el botón «Abrir» de Zoom (app.zoom.us/wc) o la app de escritorio."),
        ("chat.sefaria.org", "Asistente de IA de Sefaria: excluido a propósito (Sefaria textos funciona sin esto)."),
        ("www.argentina.gob.ar", "Portada estatal con noticias y fotos de personas: excluida a propósito. Mi Argentina (trámites) entra por mi.argentina.gob.ar."),
        ("www.arca.gob.ar", "Portada de ARCA con banners: excluida a propósito. Entrá directo con Clave Fiscal (auth.afip.gob.ar)."),
        ("telecentro.net.ar", "Portal Wi-Fi de Telecentro: si estás conectándote a WiFi Calle, usá la sección «Portal Cautivo» del menú izquierdo (sin contraseña)."),
        ("maps.google.com", "Google Maps: no está incluido."),
        ("maps.googleapis.com", "Mapas y Street View: no está incluido."),
        ("maps.gstatic.com", "Mapas: no está incluido."),
        ("streetviewpixels-pa.googleapis.com", "Street View: no está incluido."),
        ("encrypted-tbn*.gstatic.com", "Miniaturas del buscador de imágenes de Google: bloqueado a propósito."),
        ("storage.googleapis.com", "Almacenamiento público de Google Cloud (contenido de cualquiera): no recomendado."),
        ("firebasestorage.googleapis.com", "Archivos públicos de Firebase (contenido de cualquiera): no recomendado."),
        ("accounts.youtube.com", "Chequeo de sesión del inicio de sesión de Google: lo incluyen los botones de Google (no habilita YouTube)."),
        ("youtube.com", "YouTube: bloqueado a propósito."),
        ("youtube-nocookie.com", "Videos de YouTube incrustados: bloqueado a propósito."),
        ("youtubei.googleapis.com", "YouTube: bloqueado a propósito."),
        ("youtube.googleapis.com", "Reproductor de YouTube: bloqueado a propósito."),
        ("ytimg.com", "Imágenes de YouTube: bloqueado a propósito."),
        ("googlevideo.com", "Videos de YouTube: bloqueado a propósito."),
        ("ggpht.com", "Imágenes de YouTube: bloqueado a propósito."),
        ("youtu.be", "YouTube: bloqueado a propósito."),
        ("tenor.com", "GIFs animados (Tenor): se bloquean a propósito."),
        ("tenor.googleapis.com", "GIFs animados (Tenor): se bloquean a propósito."),
        ("google-analytics.com", "Estadísticas: no hace falta."),
        ("analytics.google.com", "Estadísticas: no hace falta."),
        ("googletagmanager.com", "Estadísticas y publicidad: no hace falta."),
        ("doubleclick.net", "Publicidad: no hace falta."),
        ("googlesyndication.com", "Publicidad: no hace falta."),
        ("googleadservices.com", "Publicidad: no hace falta."),
        ("facebook.net", "Seguimiento de Facebook: no hace falta."),
        ("facebook.com", "Facebook: no hace falta."),
        ("cloudflareinsights.com", "Estadísticas: no hace falta."),
        ("weather2day.co.il", "Widget del clima de prog.co.il: opcional, no incluido."),
        // Validacion de certificados (sesion 11): los hosts de PKI de las CAs grandes ya vienen en
        // "Esenciales del sistema". Estos avisan de los que quedan afuera a proposito.
        ("www.microsoft.com", "Sitio de Microsoft. Solo hace falta si un programa o un sitio alojado en Azure falla por certificado (usa www.microsoft.com/pkiops)."),
        // CDNs que sirven archivos de cualquiera
        ("cdn.jsdelivr.net", "CDN que sirve archivos de cualquiera (npm/GitHub): permitir solo si un sitio permitido no funciona sin esto."),
        ("unpkg.com", "CDN que sirve archivos de cualquiera (npm): permitir solo si un sitio permitido no funciona sin esto."),
        // DNS seguro de los navegadores (LockSuite lo desactiva por directiva)
        ("cloudflare-dns.com", "«DNS seguro» del navegador (Cloudflare): no hace falta, LockSuite resuelve los nombres. No permitir."),
        ("dns.google", "«DNS seguro» del navegador (Google): no hace falta, LockSuite resuelve los nombres. No permitir."),
        ("use-application-dns.net", "Prueba de Firefox para su «DNS seguro»: que quede bloqueada hace que Firefox use el DNS de LockSuite. No permitir."),
        // Microsoft: lo que Windows intenta en segundo plano y no hace falta
        ("bing.com", "Bing (buscador de Microsoft): bloqueado a propósito."),
        ("msn.com", "MSN (noticias de los Widgets de Windows): bloqueado a propósito."),
        ("copilot.microsoft.com", "Copilot (IA de Microsoft): bloqueado a propósito."),
        ("events.data.microsoft.com", "Telemetría de Windows: no hace falta."),
        ("storeedgefd.dsx.mp.microsoft.com", "Tienda de Microsoft: no incluida."),
        ("displaycatalog.mp.microsoft.com", "Tienda de Microsoft: no incluida."),
        ("login.live.com", "Cuenta Microsoft (OneDrive, Outlook.com, inicio de sesión de Windows): permitir solo si se usa una cuenta Microsoft."),
        ("github.com", "LockSuite se actualiza solo por su cuenta sin abrir GitHub al navegador; permitir solo si el usuario necesita programar en GitHub."),
        ("api.github.com", "LockSuite se actualiza solo por su cuenta sin abrir GitHub al navegador; permitir solo si el usuario necesita programar en GitHub."),
        ("githubusercontent.com", "LockSuite se actualiza solo por su cuenta sin abrir GitHub al navegador; permitir solo si el usuario necesita programar en GitHub."),
    };

    // ------------------------------------------------------------------------------------
    // API
    // ------------------------------------------------------------------------------------

    /// <summary>Busca un preset por id (null si no existe).</summary>
    public static PresetDefinition? Find(string? id)
    {
        if (string.IsNullOrWhiteSpace(id)) return null;
        foreach (var def in Catalog)
            if (string.Equals(def.Id, id, StringComparison.OrdinalIgnoreCase)) return def;
        return null;
    }

    /// <summary>Crea el paquete de config de un preset.</summary>
    public static DomainPack ToPack(PresetDefinition def, bool enabled) => new()
    {
        Id = def.Id,
        Name = def.Name,
        Enabled = enabled,
        BuiltIn = true,
        Blocks = def.Blocks,
        Domains = def.Domains.ToList()
    };

    /// <summary>Esenciales del sistema: sin esto Windows muestra "sin internet" o fallan los certificados.
    /// Viene activado por defecto y conviene no desactivarlo.</summary>
    public static DomainPack SystemEssentials() => ToPack(Find(IdSystem)!, true);

    public static DomainPack MercadoPago() => ToPack(Find(IdMercadoPago)!, true);

    public static DomainPack KosherBlock() => ToPack(Find(IdKosherBlock)!, true);

    /// <summary>Configuracion inicial de fabrica, con los presets en su estado por defecto.</summary>
    public static WhitelistConfig DefaultConfig() => new()
    {
        Version = WhitelistConfig.CurrentVersion,
        EnabledExtensions = ExtensionsCatalog.DefaultEnabledIds(),
        Packs = Catalog.Select(d => ToPack(d, d.EnabledByDefault)).ToList()
    };

    /// <summary>True si el host esta en el bloqueo fijo de fabrica (buscador de Google / Gemini).</summary>
    public static bool IsKosherBlocked(string? host)
        => DomainMatcher.MatchesAny(KosherBlockDomains, host);

    /// <summary>True si un patron que se quiere permitir abarcaria el buscador de Google o Gemini.</summary>
    public static bool CoversKosherBlockedSites(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return false;
        foreach (var probe in KosherProbeHosts)
            if (DomainMatcher.PatternMatches(pattern, probe)) return true;
        return false;
    }

    /// <summary>
    /// Explicacion corta para un dominio bloqueado (pestana "Bloqueados recientes"):
    /// por que esta bloqueado y si conviene o no habilitarlo. Null si no hay nada que decir.
    /// </summary>
    public static string? ExplainBlocked(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return null;
        if (IsKosherBlocked(host))
            return "Bloqueo fijo (buscador de Google, Gemini, proxy de Traductor o Mercado Play): queda bloqueado aunque se permitan otros servicios.";
        foreach (var (pattern, note) in BlockedNotes)
            if (DomainMatcher.PatternMatches(pattern, host)) return note;
        if (LooksLikeCertificateInfrastructure(host))
            return "Parece un servidor de validación de certificados (OCSP/CRL) de una autoridad certificante: no es contenido. " +
                   "Conviene permitirlo si un sitio permitido muestra «La conexión no es privada».";
        return null;
    }

    /// <summary>
    /// Heuristica para "Bloqueados recientes": hosts cuya primera etiqueta indica infraestructura de
    /// certificados (ocsp, ocsp2, crl, crl3, ...). Las CAs grandes ya vienen en "Esenciales del sistema";
    /// esto ayuda al tutor a reconocer las de CAs chicas o locales (p. ej. de un sitio del gobierno).
    /// </summary>
    public static bool LooksLikeCertificateInfrastructure(string? host)
    {
        var h = DomainMatcher.Normalize(host);
        int dot = h.IndexOf('.');
        if (dot <= 0 || h.IndexOf('.', dot + 1) < 0) return false;   // al menos tres etiquetas: ocsp.ca.com
        var first = h.AsSpan(0, dot);
        return StartsWithThenDigits(first, "ocsp") || StartsWithThenDigits(first, "crl");
    }

    // "ocsp", "ocsp2", "crl", "crl3"... pero no "crlx" ni "ocspfoo".
    private static bool StartsWithThenDigits(ReadOnlySpan<char> label, string prefix)
    {
        if (!label.StartsWith(prefix.AsSpan(), StringComparison.Ordinal)) return false;
        foreach (char c in label[prefix.Length..])
            if (c < '0' || c > '9') return false;
        return true;
    }

    // Une listas sin repetir y respetando el orden.
    private static string[] Combine(params string[][] lists)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>();
        foreach (var list in lists)
            foreach (var d in list)
                if (seen.Add(d)) result.Add(d);
        return result.ToArray();
    }
}
