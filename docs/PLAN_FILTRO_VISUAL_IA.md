# Análisis y Plan Técnico — Filtro Visual Local por IA (Cuerpos Humanos) en LockSuite Windows

> **Estado:** Propuesta técnica y plan de arquitectura (aún no implementado en código).  
> **Fecha:** 2026-12-17  
> **Objetivo del documento:** Definir con precisión qué se quiere lograr, por qué debe integrarse dentro de `LockSuite.Service` para ser hermético, y cuál es el plan paso a paso para implementarlo de forma rápida, liviana y sin fugas.

---

## 1. Qué se quiere lograr (Requisitos exactos)

El objetivo es habilitar un **modo de apertura controlada** para sitios web específicos (portales de noticias, tiendas, foros, catálogos) donde **la página cargue normalmente (texto, diseño, audio si corresponde), pero sin dejar ver cuerpos humanos ni partes del cuerpo**, cumpliendo 5 condiciones clave:

1. **Cobertura máxima (prioridad al *cero-fugas*):** detectar y tapar **cualquier cuerpo humano o parte del cuerpo** (sin depender de distinguir hombre vs. mujer): rostros, cabezas, torsos, cuerpos completos o parciales, brazos, piernas, manos y pies.
2. **Hermético e imposible de evadir desde cuenta estándar:** debe ser parte nativa de `LockSuite.Service` (`SYSTEM`), no una simple extensión de navegador que se pueda esquivar con F12 (DevTools), modo incógnito, caché, `curl`, PowerShell u otra app.
3. **Rápido y de bajo consumo:** impacto mínimo en RAM cuando no se usa, aceleración local eficiente al navegar, y caché agresiva para no re-analizar imágenes repetidas.
4. **Videos, GIFs y animaciones bloqueados directo (0% CPU de IA):** cualquier `video/*`, stream (`.m3u8`, `.mpd`), `GIF` o imagen animada (`APNG`, `WebP animado`, `AVIF animado`) se corta antes de descargar/decodificar para ahorrar CPU y evitar fugas cuadro a cuadro.
5. **Censura quirúrgica anti-silueta:** cuando una imagen contiene personas, **no descartar toda la foto** si hay contenido útil alrededor (productos, paisajes, texto), sino **censurar únicamente las regiones donde hay personas** de forma tan agresiva que **no se distinga ni siquiera la forma o postura** (y censurar la imagen entera únicamente en primeros planos extremos o casos ambiguos).

---

## 2. Por qué debe vivir en `LockSuite.Service` y no solo en una extensión

Una extensión de navegador (como `מסנן מהדרין - AI`) opera **después** de que la imagen ya bajó por la red al proceso del navegador. En Windows 11, eso deja múltiples vías de evasión y puntos ciegos:

| Vector de evasión / fallo | Solo con extensión de navegador | Integrado en `LockSuite.Service` (red) |
|---|---|---|
| **DevTools (F12 → Network / quitar CSS)** | La imagen original está en memoria/red y se ve sin filtro salvo bloquear F12 por política. | **Cerrado:** el navegador jamás recibe los bytes originales; desde la red ya llega censurada. |
| **`curl.exe`, PowerShell o apps portables** | Como el dominio está abierto en WFP, cualquier app fuera de Chrome baja la foto limpia. | **Cerrado:** WFP fuerza todo TCP 443/80 de todas las apps a pasar por `LockSuite.Service`. |
| **Modo Incógnito / Invitado / otro navegador** | Requiere bloquear perfiles y navegadores alternativos por separado. | **Cerrado:** aplica por igual a Chrome, Edge, Brave, Firefox, WebView2 o scripts. |
| **Miniatura EXIF oculta dentro del JPEG** | Algunos visores o scripts leen la miniatura original embebida en `APP1`. | **Cerrado:** el servicio re-codifica eliminando metadatos EXIF/XMP/miniaturas. |
| **Descarga parcial (`Range`) / `data:image` / `blob:`** | El DOM puede manipular blobs o URLs antes de que el observador JS termine. | **Cerrado:** el proxy normaliza `Range`, filtra `data:image` y restringe `blob:` vía CSP. |

> **Conclusión de hermeticidad:** para que un usuario estándar no pueda extraer jamás la imagen sin censura, los bytes filtrados deben generarse **antes** de cruzar `127.0.0.1` hacia el cliente.

---

## 3. Decisión arquitectónica clave: MITM Selectivo por Dominio

Actualmente, [SniProxy.cs](file:///c:/Locksuite%20windows/src/LockSuite.Service/Proxy/SniProxy.cs) hace *passthrough* TCP puro leyendo únicamente el `ClientHello` SNI, y tanto [CONTEXTO_IA.md](file:///c:/Locksuite%20windows/CONTEXTO_IA.md) (§3) como [ANALISIS_VIABILIDAD.md](file:///c:/Locksuite%20windows/docs/ANALISIS_VIABILIDAD.md) (§5) dejan afuera un proxy MITM global.

Hacer MITM sobre **todo internet** sería contraproducente (rompería apps con *certificate pinning*, elevaría el consumo y expondría tráfico privado como Gmail, Drive o bancos).

La solución óptima es **MITM Selectivo (solo bajo demanda y por dominio):**

- **99% de los sitios (Gmail, Drive, Docs, Mercado Pago, bancos, ARCA, sistema):** siguen exactamente en **passthrough TLS sin descifrar**, igual que hoy en `v0.6.14`.
- **Solo los paquetes/dominios marcados con `VisualFilter = true`:** `SniProxy` bifurca la conexión tras leer el SNI y termina TLS localmente con `SslStream` usando una **Autoridad Certificadora (CA) raíz local única por PC**.

### Invariantes de seguridad obligatorias para el MITM selectivo

1. **Clave privada única por instalación (nunca compartida):** la CA se genera en la máquina durante la instalación/activación; su clave privada se cifra con DPAPI (`LocalMachine`) o se guarda en un contenedor CNG accesible **únicamente a `SYSTEM`** (ACL NTFS heredada removida en `%ProgramData%\LockSuite\certs`), y el certificado público se instala en `LocalMachine\Root`.
2. **Aislamiento estricto por lista (`ConfigManager.NeedsVisualFilter(host)`):** `SniProxy` **prohíbe por código** emitir certificados hoja o abrir `SslStream` para cualquier dominio que no tenga `VisualFilter = true` activo.
3. **Validación estricta del servidor real (*upstream*):** el servicio valida la cadena TLS real del servidor remoto con el almacén de confianza de Windows. Si el servidor tiene certificado inválido o vencido, corta la conexión (no degrada la seguridad TLS).
4. **Cobertura en Firefox:** [BrowserExtensionPolicyManager.cs](file:///c:/Locksuite%20windows/src/LockSuite.Service/Browsers/BrowserExtensionPolicyManager.cs) agrega `ImportEnterpriseRoots = 1` en `HKLM\SOFTWARE\Policies\Mozilla\Firefox\Certificates` para que Firefox confíe en `LocalMachine\Root`.
5. **Cierre de fugas entre dominios (CDNs y CSP):**
   - Los sitios modernos cargan su HTML desde `www.ejemplo.com` y sus fotos desde `cdn.ejemplo.com` o `img.ejemplo.com`. Todo host de imágenes del paquete debe quedar marcado con `VisualFilter = true`.
   - Además, en respuestas HTML de un host filtrado, el proxy inyecta/endurece `Content-Security-Policy` (`CSP`) para bloquear `media-src 'none'`, `object-src 'none'`, prohibir `blob:` en imágenes/medios y restringir `img-src` a `'self'` + hosts que también estén en modo `VisualFilter`.

---

## 4. Diseño del Motor de Filtrado y Censura Local

### 4.1 Flujo completo por petición en dominio con `VisualFilter`

```mermaid
flowchart TD
    A["Cliente TCP/443 -> SniProxy (127.0.0.1)"] --> B{"Host en VisualFilter?"}
    B -- "No (99% sitios)" --> C["Passthrough TLS crudo actual (sin descifrar)"]
    B -- "Si" --> D["SslStream local (ALPN http/1.1) + SocketHttpHandler upstream"]
    D --> E["Normalizar request: quitar Range, quitar avif/jxl de Accept"]
    E --> F{"Es URL/MIME de video o streaming?"}
    F -- "Si (video/*, .mp4, .m3u8, .mpd, .ts)" --> G["Bloquear 403/204 inmediato (0 bytes bajados, 0% CPU)"]
    F -- "No" --> H["Leer headers + primeros 64 bytes (magic sniffing)"]
    H --> I{"Es GIF, APNG, WebP animado o AVIF animado?"}
    I -- "Si" --> J["Bloquear / devolver stub estatico 1x1 (0% CPU de IA)"]
    I -- "No, es HTML/CSS/JSON" --> K["Inyectar CSP estricto + filtrar data:image/* > 256B"]
    I -- "No, es imagen estatica" --> L{"Hit en Cache SHA-256?"}
    L -- "Si (< 0.1 ms)" --> M["Devolver bytes ya censurados o limpios"]
    L -- "No" --> N["Motor IA en cascada (DirectML GPU o CPU AVX2)"]
    N --> O{"Detecta persona, cara, parte o piel sospechosa?"}
    O -- "No (limpia)" --> P["Guardar en cache + enviar imagen (sin EXIF thumbnail)"]
    O -- "Si" --> Q["Expandir cajas +25%, fusionar, pixelar + blur extremo, quitar EXIF"]
    Q --> R["Guardar en cache + enviar imagen censurada"]
    O -- "Fallo decodificacion / >15MB" --> S["Fail-closed: bloquear o devolver recuadro neutro"]
```

### 4.2 Bloqueo instantáneo de video, GIF y formatos trampa (0% CPU de IA)

Para cumplir con *"bloquear directo sin analizar para ahorrar CPU"*, no se confía en la extensión de la URL ni solo en `Content-Type`:

- **Videos y streaming:** cualquier `Content-Type` `video/*`, `application/vnd.apple.mpegurl`, `application/x-mpegurl`, `application/dash+xml`, `video/mp2t` o ruta `.mp4`, `.webm`, `.mkv`, `.mov`, `.avi`, `.m3u8`, `.mpd`, `.ts`, `.m4s` se corta en el handshake HTTP (`403` / `204`) antes de leer el cuerpo.
- **Imágenes animadas (sniffeo de *magic bytes* en < 0,01 ms):**
  - **GIF:** `GIF87a` / `GIF89a` → bloqueado directo.
  - **APNG:** archivo PNG con chunk `acTL` antes de `IDAT` → bloqueado directo.
  - **WebP animado:** contenedor `RIFF...WEBP` con chunk `VP8X` y bit de animación `0x02` encendido → bloqueado directo.
  - **AVIF/HEIF:** eliminando `image/avif` y `image/jxl` del header `Accept` que el proxy envía al servidor, casi el 100% de los servidores/CDNs devuelven automáticamente **WebP o JPEG** estándar; si aun así llega un AVIF animado (`avis`), se bloquea.
- **Imágenes embebidas (`data:image/...`):** en respuestas HTML/CSS/JSON de sitios filtrados se intercepta cualquier `data:image/*` mayor a `256 bytes` (los placeholders `1×1` pasan, los `data:image/gif` se bloquean y las fotos base64 pasan por el mismo motor IA antes de llegar al navegador).
- **SVG (`image/svg+xml`):** se bloquean SVGs mayores a `8 KB` o que contengan `<image>`, `data:image`, `<foreignObject>` o referencias externas (opcionalmente rasterizando los medianos con `SkiaSharp` si hiciera falta en algún sitio específico).
- **WebSockets y `Range`:** se elimina el header `Range` en pedidos de imágenes para evitar entregas parciales que impidan inspeccionar el archivo completo (*fail-closed*), y se bloquean WebSockets binarios en dominios filtrados salvo necesidad comprobada.

### 4.3 Detección en cascada ("Recall-First" para que no se escape ninguna parte)

Un error típico de usar un solo detector (como `YuNet` solo para caras, o `YOLO` estándar solo para cuerpo entero) es que cada uno tiene puntos ciegos. Por eso se diseña una **cascada liviana de 3 señales complementarias** sobre `Microsoft.ML.OnnxRuntime.DirectML`:

1. **Pre-procesamiento seguro:**
   - Decodificación estricta por *magic bytes* con `SkiaSharp` (con tope de memoria/resolución para evitar *decompression bombs*, p. ej. máx. `15 MB` y `4096×4096`).
   - **Normalización de orientación EXIF** antes de inferir (fotos sacadas con celular rotadas 90°/270° fallan en detectores si no se rotan primero).
   - **Exclusión mínima:** solo íconos diminutos (`<= 20×20` px) pasan sin IA; miniaturas pequeñas (`32×32`, `48×48`, avatares) **sí se analizan**.
2. **Señal 1 — Detector de cuerpos completos/parciales + partes del cuerpo (modelo principal):**
   - **Fase inicial rápida:** `YOLO11n` (clase `person`, ~3–6 MB cuantizado INT8/FP16) con umbral de confianza **bajo (`0.22`)** para maximizar sensibilidad. Para banners anchos o collages altos (`aspect ratio > 2.2` o lado `> 1280 px`), se divide automáticamente en **cuadrantes solapados (*tiling*)** para que personas chicas no se pierdan al reescalar a `640×640`.
   - **Mejora recomendada (Fase B — un solo modelo unificado):** fine-tuning de `YOLO11n` combinando `COCO person` + clases de **OpenImages v7** (`Human body`, `Human face`, `Human head`, `Human arm`, `Human leg`, `Human hand`, `Human foot`, `Human hair`) + ilustraciones/maniquíes. En **una sola pasada (~8–15 ms)** devuelve cajas exactas tanto de cuerpos enteros como de extremidades sueltas.
3. **Señal 2 — Detector dedicado de rostros y perfiles (`YuNet`):**
   - `face_yunet_2023mar.onnx` (**232 KB**, ~2–5 ms) con umbral `0.30`. Atrapa retratos muy cercanos, avatares pequeños y multitudes donde el detector de cuerpo general pierde precisión.
4. **Señal 3 — Red de seguridad para primeros planos de piel/torso sin silueta:**
   - Complemento con detector liviano de partes expuestas (tipo `NudeNet 320n` ONNX o clasificador binario `MobileNetV3` *"contiene anatomía/piel humana"* ~3 MB) + detector de bloques de piel (`YCbCr + HSV`) sobre las regiones que **no** quedaron cubiertas por las cajas de Señal 1 y 2.
   - **Regla *fail-safe*:** si tras aplicar las cajas localizadas la verificación residual sobre el resto de la imagen sigue detectando piel/anatomía extensa no explicada, se **censura la imagen completa**.

> **Compromiso transparente:** con umbrales pensados para *"no dejar pasar nada"*, habrá **falsos positivos moderados** (maniquíes de vidriera, estatuas, muñecos o alguna prenda vacía colgada pueden aparecer borroneados). Ese sesgo conservador es intencional y mucho preferible a dejar pasar una imagen real.

### 4.4 Censura quirúrgica anti-silueta ("que no se note ni siquiera la forma")

Un simple `blur(10px)` sobre una caja ajustada **no alcanza**, porque deja intuir colores de piel, contorno corporal o extremidades saliendo por los bordes. El renderizador en `SkiaSharp` aplicará 4 pasos sobre cada imagen con detecciones:

1. **Expansión generosa de cajas (`+20%` a `+25%`):** cada rectángulo detectado se agranda en todas direcciones para cubrir pelo, bordes de ropa, manos o pies que suelen rodear el torso/cabeza.
2. **Fusión de regiones cercanas:** cajas que se tocan o están a menos de `16 px` se fusionan en un único bloque para que no queden franjas finas visibles entre dos personas juntas.
3. **Ofuscación destructiva en 3 capas (matemáticamente irreversible):**
   - **Capa A — Pixelado grueso extremo:** reducir el recorte a bloques grandes (mínimo `24×24 px` por celda o `1/12` del ancho/alto) y re-escalar sin suavizado (*Nearest Neighbor*). Destruye todo rasgo facial, pliegue o detalle fino.
   - **Capa B — Blur Gaussiano pesado:** aplicar `SKImageFilter.CreateBlur(sigma, sigma)` con `sigma = max(28, minDim * 0.22)` extendido suavemente en el borde. Borra completamente cualquier contorno o silueta humana.
   - **Capa C — Atenuación de contraste / tinte neutro:** reducir saturación y contraste (mezcla al ~30–40% con gris neutro esmerilado) para que ni siquiera las siluetas por contraste claro/oscuro se distingan.
   - *(Modo alternativo configurable por el tutor)*: **Máscara opaca sólida** (recuadro gris neutro esmerilado opaco 100% sobre la caja expandida; aún más rápida y 0% de forma visible).
4. **Re-codificación limpia sin metadatos:** guardar como JPEG/WebP/PNG **sin ningún bloque EXIF/XMP/IPTC**, garantizando que no viaje la miniatura original sin censurar dentro del archivo.

### 4.5 Velocidad y bajo consumo de recursos

- **Aceleración híbrida automática:** `Microsoft.ML.OnnxRuntime.DirectML` usa automáticamente la GPU integrada (Intel UHD/Iris, AMD Radeon) o dedicada (NVIDIA) vía DirectX 12 en Windows 11, y cae automáticamente a CPU SIMD (`AVX2`/`VNNI`) si no hay GPU compatible.
- **Caché de dos niveles por hash SHA-256:**
  - RAM LRU (`64 MB`) para respuesta instantánea en `< 0,1 ms` al navegar entre páginas del mismo sitio.
  - Disco en `%ProgramData%\LockSuite\cache\visual` (tope `256 MB`, TTL 7 días, ACL `SYSTEM`/`Administrators`).
- **Carga perezosa (*Lazy Load*):** si el tutor no tiene ningún dominio con `VisualFilter = true` habilitado, el motor ONNX **no carga modelos en RAM (0 MB extra)** y se descarga tras 15 min de inactividad.
- **Concurrencia acotada:** `SemaphoreSlim` de `2` a `4` inferencias simultáneas máximo, evitando saturar CPU o bloquear el DNS/WFP del servicio cuando una página pide 30 fotos a la vez.

---

## 5. Plan de Implementación Detallado (Por Fases)

### Fase 0 — Prototipo y Benchmark Local (Validación antes de tocar el Servicio)
**Objetivo:** medir tiempos reales (ms), RAM, tasa de escape y calidad del blur antes de modificar `LockSuite.Service`.
1. Crear una herramienta/proyecto temporal de prueba (`tools/VisualFilterBenchmark`, fuera del instalador) en `.NET 8` con `Microsoft.ML.OnnxRuntime.DirectML` y `SkiaSharp`.
2. Reunir un set local de validación variado (~100–200 imágenes): cuerpo entero, multitudes, primeros planos de cara, primeros planos de brazo/pierna/torso sin cara, dibujos/ilustraciones, productos sin personas, paisajes y textos.
3. Probar la cascada (`YOLO11n` + `YuNet` + detector de partes/piel) y medir:
   - Tiempo promedio por imagen (`< 25 ms` objetivo en DirectML / `< 50 ms` en CPU).
   - Memoria RAM pico del proceso (`< 250 MB` objetivo).
   - **Cero escapes** en imágenes de prueba + ajuste del algoritmo de pixelado/blur para confirmar visualmente que no se note la forma.
4. Decidir si hace falta fine-tuning de `YOLO11n` sobre OpenImages (`Human*`) + COCO `person` para unificar cuerpo + partes en un solo modelo liviano.

### Fase 1 — Configuración, Catálogo y CA Local (`Core` + `Service` + `Installer`)
1. **`LockSuite.Core` (`WhitelistConfig.cs`, `Presets.cs`, `PresetSync.cs`, `IpcMessages.cs`):**
   - Agregar propiedad `VisualFilter` (`bool`, default `false`) en `DomainPack` (o lista `VisualFilterDomains` para dominios puntuales del tutor).
   - Agregar helper `ConfigManager.NeedsVisualFilter(string host)` usando `DomainMatcher` con prioridad para `Blocks`.
   - Nuevo comando IPC autenticado `SetVisualFilter` (requiere `SessionToken` de tutor).
2. **Gestión segura de CA local (`LocalCaManager.cs` en `LockSuite.Service/Proxy/`):**
   - Generar CA raíz ECDSA P-256 / RSA-2048 única por máquina (10 años) solo cuando se habilita `VisualFilter` por primera vez.
   - Guardar certificado público en `LocalMachine\Root` y clave privada cifrada bajo `%ProgramData%\LockSuite\certs` (ACL `SYSTEM`/`Administrators`).
   - Caché en memoria de certificados hoja por host (ECDSA P-256, validez corta 7 días, generación `< 3 ms`).
   - Limpieza explícita del certificado raíz LockSuite en `Program.cs --uninstall` y en [LockSuiteSetup.iss](file:///c:/Locksuite%20windows/installer/LockSuiteSetup.iss).
3. **Política Firefox (`BrowserExtensionPolicyManager.cs`):**
   - Escribir `Certificates\ImportEnterpriseRoots = 1` mientras haya filtros activos y limpiarlo al desinstalar.

### Fase 2 — Inspector HTTPS/HTTP Selectivo en `SniProxy.cs`
1. **Bifurcación limpia sin afectar sitios normales:**
   - En `SniProxy.HandleHttpsClientAsync`, tras validar `IsAllowed(host)`:
     - Si `!_configManager.NeedsVisualFilter(host)` → **ruta actual 100% intacta** (passthrough crudo sin descifrar).
     - Si `_configManager.NeedsVisualFilter(host)` → delegar el socket + `rawStream` (los bytes ya leídos del `ClientHello`) a un `MemoryPrefixStream` envuelto en `SslStream` (ALPN `http/1.1`).
2. **Reenvío HTTP/1.1 controlado (`VisualInspectionProxy.cs`):**
   - Pool `SocketsHttpHandler` con validación estricta de certificado upstream, descompresión automática (`gzip`, `deflate`, `br`), y `AllowAutoRedirect = false` (para reenviar `30x` al navegador y validar cada host destino contra WFP/SNI).
   - Normalización de headers: quitar `Range`/`If-Range` en pedidos de media, quitar `image/avif` e `image/jxl` de `Accept`, forzar `Alt-Svc` vacío.
   - Bloqueo inmediato en headers para `video/*`, playlists `.m3u8`/`.mpd`, WebSockets binarios no permitidos y archivos `> 15 MB`.
   - Bloqueo inmediato por *magic bytes* para `GIF`, `APNG`, `WebP animado`, `AVIF animado`.
   - En HTML/CSS/JSON: inyección/endurecimiento de `Content-Security-Policy` + filtrado inline de `data:image/*` > `256 B` + invalidación de caché previa (`Clear-Site-Data: "cache"`) en el primer acceso tras activar el filtro.
   - **Strict fail-closed:** nunca enviar bytes de imagen al navegador antes de terminar la inspección/censura.

### Fase 3 — Motor `VisualFilterEngine` + `CensorshipRenderer` + Tests
1. Empaquetar los modelos `.onnx` validados en Fase 0 dentro de `{app}\service\models\` (protegidos por ACL de `{app}\service`, offline 100% sin descargas externas).
2. Implementar:
   - `VisualFilterCache`: LRU en RAM + disco SHA-256 con límite de tamaño.
   - `VisualModelRunner`: carga perezosa en `OnnxRuntime.DirectML` (fallback CPU), normalización EXIF, inferencia en cascada + tiling en imágenes grandes + chequeo residual de piel.
   - `CensorshipRenderer`: expansión `+25%`, fusión de cajas, pixelado + blur gaussiano extremo + desaturación (y modo máscara opaca), re-encode sin metadatos.
3. Agregar suite completa de pruebas en `tests/LockSuite.Service.Tests/` (simulando proxy MITM selectivo sobre `localhost` con certificados de test, bloqueo de GIF/video/APNG/animated-WebP, detección/censura de imágenes sintéticas/de prueba, `data:image`, `Range`, CSP, verificación de que los dominios normales NO usan `SslStream`).

### Fase 4 — Interfaz WPF (`LockSuite.UI`) e Instalador
1. En **Configuración** (detrás de contraseña de tutor):
   - Toggle por paquete / dominio: *"Ocultar cuerpos humanos en imágenes (IA local)"* con aviso claro de sus límites (bloquea videos/GIFs, requiere reinicio/cierre de pestañas abiertas si tenían caché previa).
   - Selector de estilo de censura: *Blur extremo anti-forma* (predeterminado) o *Máscara opaca*.
   - Opción en **Sistema** para vaciar la caché visual y ver estado de aceleración (`DirectML GPU` / `CPU`).
2. Actualizar `LockSuiteSetup.iss` para incluir `{app}\service\models\` y limpiar el certificado CA raíz al desinstalar.

### Fase 5 — Pruebas Reales en VM Aislada y Ajuste Fino
1. Probar en VM Windows 11 limpia (cuenta estándar vs. admin) sobre sitios reales (ej. portales de noticias hebreos/españoles, catálogos de tiendas).
2. Verificar intentos de evasión: F12 DevTools, `curl.exe`, PowerShell `Invoke-WebRequest`, Incógnito, Firefox, Edge, Chrome, descarga directa de `.jpg`/`.webp`/`.gif`/`.mp4`, inspección de EXIF thumbnails y caché previa.
3. Ajustar umbrales y márgenes de blur según falsos positivos/negativos reales antes de liberar versión.

---

## 6. Presupuesto de Recursos y Límites Honestos

- **Espacio en disco adicional:** ~`15–35 MB` para modelos ONNX + `OnnxRuntime.DirectML` + `SkiaSharp` (conviene tenerlo en cuenta porque los instaladores de actualización hoy rondan ~70 MB; subiría a ~95–110 MB, o se podrían descargar/verificar modelos por SHA-256 solo si se activa).
- **Consumo de RAM:** `0 MB` extra si no hay sitios con filtro visual activos; `~150–250 MB` adicionales en `LockSuite.Service` mientras el motor esté cargado (liberables tras inactividad).
- **Latencia:** `< 0,1 ms` en caché; `~10–35 ms` por imagen nueva (procesando hasta 2–4 en paralelo).
- **Límites que debemos asumir desde el día 1:**
  1. **Sin garantía matemática del 100% en IA:** aunque la cascada + umbrales bajos + bloqueo de video/GIF cubren la inmensa mayoría de los casos, dibujos abstractos, figuras diminutas (`< 20 px`) o partes muy ambiguas pueden generar algún falso positivo o un caso límite puntual.
  2. **Gráficos generados por JS puro en `<canvas>` / WebGL sin archivo ni `data:image`:** no viajan como imagen por la red; solo existen en memoria JS del navegador.
  3. **Apps con *certificate pinning* duro:** no aceptan ninguna CA corporativa/local en esos dominios marcados (los navegadores estándar Chrome, Edge, Brave y Firefox sí funcionan con normalidad).
  4. **Cambio explícito de alcance:** requiere aprobar la excepción documentada de **MITM selectivo exclusivamente en dominios marcados con `VisualFilter`**, manteniendo intacto el principio de **cero descifrado** en todo el resto del tráfico.
