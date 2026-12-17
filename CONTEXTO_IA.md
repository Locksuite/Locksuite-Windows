# Contexto Maestro para IA — LockSuite Windows

> **Única fuente de la verdad del proyecto.** Si el usuario te pidió *"lee el archivo de contexto para IA"*, este archivo te da el panorama completo para empezar a trabajar de inmediato sin escanear todo el repositorio desde cero.
> **No leas `docs/historial/`** salvo que el usuario pida consultar explícitamente un acta o auditoría vieja: todo lo vigente ya está resumido acá.

## 1. Snapshot actual

- **Versión vigente publicada:** `v0.6.11` (2026-12-16) — fuente única sincronizada en `Directory.Build.props`, `Program.Version` (`src/LockSuite.Service/Program.cs`) y `MyAppVersion` (`installer/LockSuiteSetup.iss`).
- **Repositorio GitHub oficial:** `https://github.com/Locksuite/Locksuite-Windows` (rama `main`, remoto `origin`).
- **Identidad Git / GitHub CLI:** usuario `Locksuite` (`locksuite@users.noreply.github.com`), autenticado en `gh` con scopes `repo` y `workflow`.
- **Release vigente en GitHub:** `v0.6.11` con `LockSuiteSetup-0.6.11.exe` y `SHA256SUMS.txt`.
- **Suite de tests:** **993/993 verdes** (`702` en `LockSuite.Core.Tests` + `291` en `LockSuite.Service.Tests`).
- **Entorno de desarrollo:** Windows 11 `win-x64`, .NET 8 SDK (`dotnet` o `%USERPROFILE%\.dotnet\dotnet.exe`), Inno Setup 6 (`ISCC.exe`), GitHub CLI (`gh`).
- **Preferencias del usuario:** responder en español y de forma concisa. **No tocar ni referenciar la unidad `F:`.**

---

## 2. Reglas Obligatorias de Cierre de Sesión (SEGUIR SIEMPRE)

Al terminar **cada sesión de trabajo**, antes de dar la respuesta final al usuario, ejecutá este checklist en orden:

1. **Correr toda la suite de tests (sin elevación):**
   ```powershell
   $dotnet = if (Test-Path "$env:USERPROFILE\.dotnet\dotnet.exe") { "$env:USERPROFILE\.dotnet\dotnet.exe" } else { "dotnet" }
   & $dotnet test LockSuite.sln -c Release
   ```
   Debe pasar el **100% en verde**. Correr como usuario estándar para que `WfpManagerTests` opere en modo simulación y no bloquee la red de la PC de desarrollo.
2. **Actualizar este archivo (`CONTEXTO_IA.md`):**
   - Actualizar versión, fecha, conteo de tests y cualquier cambio relevante en arquitectura, archivos, comandos o riesgos residuales.
   - Agregar una fila breve en la **Sección 8 (Historial de versiones y sesiones)** y actualizar la **Sección 9 (Próximo paso)**.
3. **Commitear, subir a GitHub y dejar listo el auto-actualizador desde el programa:**
   - **Si modificaste código, presets, UI, dependencias o instalador (todo lo que cambia el binario o su instalación):**
     1. Incrementá el número semver (`0.5.3` → `0.5.4`, etc.) y ejecutá el script oficial de publicación:
        ```powershell
        powershell -NoProfile -ExecutionPolicy Bypass -File scripts\publish-release.ps1 -Version "<X.Y.Z>" -Notes "<resumen claro de cambios>"
        ```
     2. **Qué hace `publish-release.ps1` y por qué es obligatorio usarlo:**
        - Verifica árbol Git limpio y que el tag/release no existan (commitear cambios previos antes de correr el script).
        - Actualiza `Directory.Build.props`, `Program.Version` y `MyAppVersion` en `.iss` (UTF-8 sin BOM, evitando bucles de actualización o desfases de versión entre UI y Servicio).
        - Corre `dotnet test -c Release` al 100% **después** de actualizar las versiones.
        - Limpia artefactos previos y compila `LockSuite.Service` y `LockSuite.UI` self-contained (`win-x64`) hacia `installer\publish\{service,ui}`.
        - Compila `bin\installer\LockSuiteSetup-<X.Y.Z>.exe` con `ISCC.exe`.
        - Genera `bin\installer\SHA256SUMS.txt` (`<sha256_minúsculas>  LockSuiteSetup-<X.Y.Z>.exe`, ASCII sin BOM). **Crítico:** `UpdateManager` exige `SHA256SUMS.txt` y aborta la actualización si falta o no coincide.
        - Ejecuta `git commit` (solo archivos de versión), `git push origin main`, crea el release en GitHub en borrador (`--draft`) con ambos assets y luego lo publica (`--draft=false`, evitando carrera con GitHub Actions).
     3. **Cómo llega a los usuarios instalados:** `UpdateManager.cs` consulta `https://api.github.com/repos/Locksuite/Locksuite-Windows/releases/latest` a los `15 s` del arranque, cada 4h en operación normal, al recibir señal de red lista (`NotifyNetworkReady`), con backoff progresivo ante fallos (`30s → 2m → 10m → 30m → 4h`) o al pulsar `"Buscar actualizaciones"` en la UI (`CheckForUpdates`). Descarga a `.part` con timeout por chunk (`45 s`), valida `SHA256SUMS.txt`, registra `pending-update.json`, notifica `Installing` (`3.5 s`) y ejecuta `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=...` como `SYSTEM` (`PrepareToInstall` desactiva recovery temporalmente, frena `LockSuiteService` esperando hasta `35 s`, cierra `LockSuite.UI.exe` y luego relanza la UI en sesión interactiva si estaba abierta).
     4. Verificá después con `gh release view v<X.Y.Z> --repo Locksuite/Locksuite-Windows` (no debe ser `draft` y debe tener ambos assets) y `git status` limpio.
   - **Si SOLO modificaste documentación (sin cambios en `src/` ni `installer/`):**
     - Hacé `git add`, `git commit` descriptivo y `git push origin main`. No generes un nuevo release binario (evita que los clientes bajen ~70 MB idénticos), salvo pedido expreso del usuario. Verificá `git status` limpio.
4. **Seguridad en desarrollo:** **NUNCA** ejecutes `--install`, `--start` ni el instalador con elevación en la PC de desarrollo (el filtro WFP *default-deny* cortaría su internet). Usá una VM aislada para probar el filtro real.

---

## 3. Propósito, filosofía y límites de alcance

LockSuite Windows es un filtro de internet por **lista blanca estricta (default-deny)** para equipos Windows 11 "Kosher" (control parental/comunitario consentido y visible).

- **Modelo de confianza:** cuenta **Administrador** (tutor con contraseña maestra) vs. cuenta **Estándar** (usuario del equipo).
- **Instalación de programas permitida:** el usuario estándar puede instalar y usar cualquier app (el instalador ofrece menú contextual `RunAsInvoker`: *"Instalar en mi usuario (sin administrador)"*). El control es **100% a nivel de red (WFP + DNS)**: cualquier app instalada queda sujeta a la misma lista blanca.
- **Explícitamente AFUERA del alcance (NO implementar):**
  - **Driver de kernel propio (`.sys`):** innecesario; WFP opera en kernel vía `fwpuclnt.dll` sin requerir firma EV/WHQL.
  - **Inspección HTTPS/MITM con CA raíz propia:** no descifrar contenido ni instalar certificados propios (cuando se implemente Fase 2 se hará leyendo SNI en texto plano).
  - **Blindaje anti-administrador u ocultamiento:** el programa es visible; la protección viene de la separación de cuentas, no de técnicas tipo spyware/rootkit que bloqueen al propio admin (`sc stop`).
- **Criterio Kosher con Google:** **NUNCA** habilitar `google.com`, `googleapis.com`, `gstatic.com` ni `googleusercontent.com` completos (abrirían el buscador y Gemini). Cada servicio de Google se habilita con hosts puntuales y existe el paquete prioritario `kosher-block` ("Bloqueo fijo: buscador de Google y Gemini").

---

## 4. Mapa de archivos: qué es relevante y qué es historial

### A. Código y configuración activa (relevante para desarrollo)

| Ruta | Responsabilidad principal |
|---|---|
| `CONTEXTO_IA.md` | **Documento maestro actual.** Leer al inicio y actualizar al cierre de cada sesión. |
| `Directory.Build.props` | Versión centralizada (`<Version>`, `<FileVersion>`, `<AssemblyVersion>`) para Core, Service y UI. |
| `src/LockSuite.Core/` | Lógica multiplataforma (.NET 8): `DomainMatcher.cs` (sintaxis, normalización Punycode/IDN, `TrimEnd('.')`, >90 sufijos públicos, `GetRegistrableDomain`), `WhitelistConfig.cs` (config v2 + `Blocks`/`Excluded`/`AllowLocalNetwork`/`SniInspectionEnabled`), `Presets.cs` (31 paquetes — 25 tarjetas de servicio + notas; defensa en profundidad de `KosherBlockDomains` y `CoversKosherBlockedSites`), `PresetSync.cs` (migración idempotente y limpieza de `BuiltIn` inválidos), `DomainBackupText.cs` (exportación/importación `.txt` con escape `\#`/`\|`, preservación de packs desactivados), `SniParser.cs` (parser TLS estricto + `HasBlockedEch`), `TrialConfig.cs`, `IpcMessages.cs` (`MaxRequestLineChars = 512 KB`, `UpdateStatusDto`, `ServiceStatusDto.UpdateStatus`), `LockSuiteClient.cs` (`GetStatusDetailedAsync`, `TriggerUpdateCheckAsync`, `AddBlockedDomainDetailedAsync`, `GetRecentBlockedDetailedAsync`, `TestWfpDetailedAsync`, `ChangePasswordDetailedAsync`, `DecideTrialDetailedAsync`, `SendFeedbackAsync` y verificación de dueño SYSTEM/Admin/-500). |
| `src/LockSuite.Service/` | Windows Service (`SYSTEM`): `Program.cs` (`Version`, CLI con `cli.log` + Mutex, `Install/Start/Stop/UninstallServiceCore`, `depend= BFE`, DI), `Worker.cs` (`Task.Yield` en `ExecuteAsync`, reintento SNI+NRPT, `NotifyNetworkReady`, drenaje en `StopAsync`), `Wfp/{WfpManager,IWfpManager,NativeMethods,WfpConstants}.cs` (doble sesión, `ALE_USER_ID`, `ALE_AUTH_RECV_ACCEPT`, `AllowIpPortTemporary`, enumeración `HardReset`, IPv6 local), `Dns/{DnsResolver,DnsPacket,DnsConfigurator}.cs` (UDP/TCP 53, IPv4/IPv6-only con SNI, presupuesto upstream + `SERVFAIL`/`REFUSED` fallback, truncado UDP/EDNS0, cancelación de PS en shutdown), `Proxy/SniProxy.cs` (Fase 2 passthrough `127.0.0.1:443/80`, anti-pipelining/absolute-URI/Header-smuggling, drenaje `30 s`), `Ipc/NamedPipeServer.cs` (`CheckForUpdates`, `AddBlockedDomain`, protección DoS y fugas), `Security/{SecurityManager,AclHelper}.cs` (`TryUpdate` en sesión, `HasValidAuthFileNoLock`, `WriteThrough`), `Config/ConfigManager.cs` (clone-before-write, recuperación desde `dominios-backup.txt`), `Learning/LearningManager.cs` (clones thread-safe), `Trial/TrialManager.cs` (rollback de `Decided` si falla uninstaller, monitoreo async), `CaptivePortal/CaptivePortalManager.cs` (NRPT fuera de `_lock`, `200 OK` HTML, anti-SSRF, `<form action>` restringido), `Network/UpstreamHttpConnector.cs` (timeout `5 s` por IP, sin fallback NRPT), `Feedback/FeedbackManager.cs` (sanitización PII/secretos, cola reciente de logs, manejo estricto JSON), `Updates/UpdateManager.cs` (`UpdateStatusDto`, `pending-update.json`, backoff, chunk timeout `45 s`, `/LOG`). |
| `src/LockSuite.UI/` | Cliente WPF de escritorio (`App.xaml.cs` con manejadores globales + `EventWaitHandle` para traer ventana al frente; `OnClosing` a bandeja + `TrayIconHelper` con clic simple y tooltip deduplicado con versión/estado; `MainWindow.xaml(.cs)` con versión en sidebar/Ayuda/Sistema, última comprobación en Ayuda, atajo `Ctrl+F` en buscadores, banners de actualización y botón `"Buscar actualizaciones"`, auto-relanzamiento fluido al actualizar, `TwoWay Binding` intacto en checkboxes, preservación de `<Expander>` y hora local `UtcToLocal`); `Helpers/FeedbackHelper.cs` (compresión iterativa <= 120 KB); `ViewModels/*` (`Start()`/`Dispose()` sin carrera en constructor, `TrayTooltipText`, sesión sincronizada 15 min, sin `BuildLocalConfigSnapshot`); `Views/*` (`FeedbackDialog` con `ShowWindow` modal-safe y bloqueo de cierre al enviar; `AddDomainDialog`/`PasswordDialog`/`TrialEndedDialog` con `SizeToContent="Height"`). |
| `tests/` | `LockSuite.Core.Tests` (`702` tests) y `LockSuite.Service.Tests` (`291` tests). Cubren todos los invariantes y regresiones de red/WFP/DNS/SNI/IPC/updates/portal/feedback/config/security/trial/core. Las clases de prueba usan `WfpManager(..., forceSimulation: true)`. |
| `installer/LockSuiteSetup.iss` | Instalador Inno Setup 6 (`x64compatible`): `restartreplace`, `ShouldSkipPage`/`NextButtonClick` con `WizardSilent` (evita bloqueo en sesión 0 al auto-actualizar), `PrepareToInstall` con `ApplyRestrictedAcl` completo, deshabilitación temporal de `sc failure` antes de parar el servicio (`sc query` hasta 35 s / `taskkill` + `--reset-wfp`), detección `UiWasRunning` + relanzamiento interactivo post-update (`schtasks /IT`), fallo explícito si `--install`/`--start` fallan, y desinstalación simplificada. |
| `scripts/publish-release.ps1` | Script maestro de release local (tests, versionado, publish x64, ISCC, `SHA256SUMS.txt`, git push y `gh release create`). |
| `.github/workflows/build-and-release.yml` | CI/CD en GitHub Actions para tags `v*` o `workflow_dispatch` (mantiene sincronizadas las versiones y genera `SHA256SUMS.txt`). |
| `README.md` y `LockSuite.sln` | Guía general del repo y solución .NET. |

### B. Documentación técnica viva en `docs/` (leer SOLO bajo demanda)

No hace falta leerlos al arrancar; consultalos únicamente cuando trabajes en el tema específico que documentan:
- `docs/ANALISIS_VIABILIDAD.md` — Fundamentos de arquitectura, alcance y diseño de Fase 2 (inspección SNI).
- `docs/ANALISIS_DOMINIOS_SERVICIOS.md` — Tabla host por host de Gmail, Chat, Drive, Fotos, prog.co.il, mitmachim.top y bloqueo fijo (referenciado en `Presets.cs`).
- `docs/ANALISIS_INCOMODIDADES_Y_FALLAS.md` — Análisis de fricciones reales, PKI/OCSP/CRL de CAs, DoH, portal cautivo y red local (referenciado en `CaptivePortalManager.cs`).
- `docs/dominios-copia-seguridad.txt` — Copia de seguridad de referencia en texto plano con todos los dominios permitidos y prohibidos por defecto.

### C. Carpeta de historial (`docs/historial/`) — NO RELEER en sesiones normales

Contiene registros superados de las sesiones 1 a 16 ya integrados en el código y en este documento. No los leas salvo consulta histórica explícita:
- `docs/historial/ESTADO.md` (acta anterior de sesiones 1–16)
- `docs/historial/HANDOFF_ANTIGRAVITY.md` (checklists ya ejecutados de sesiones 5, 8, 9 y 11)
- `docs/historial/PROMPT_MAESTRO.md` (plantilla de prompt reemplazada por `CONTEXTO_IA.md`)
- `docs/historial/ANALISIS_TECHLOQ.md` (comparativa inicial vs. Techloq ya absorbida en alcance)
- `docs/historial/REVISION_PRODUCCION.md` (auditoría de sesión 5 ya aplicada)
- `docs/historial/REVISION_AUTOUPDATE.md` (auditoría de sesión 8 ya aplicada)

---

## 5. Arquitectura e invariantes críticas (no romper)

### 5.1 Windows Filtering Platform (`WfpManager.cs`, `NativeMethods.cs`, `WfpConstants.cs`)
- **Doble sesión WFP (fail-closed + autolimpieza):** sesión base **no dinámica** (`flags = 0` cuando `FailClosed=true`, con reintentos `IsTransientBfeError` si BFE tarda en arrancar y dependencia `depend= BFE` en `sc`) para subcapa y filtros base; segunda sesión **siempre dinámica** (`flags = 1`) abierta **solo en `failClosed=true`** para las reglas temporales por IP (autolimpieza ante crash sin romper `--reset-wfp` ni colisionar de tiempo de vida cuando `failClosed=false`). Todas las llamadas a `FwpmEngineOpen0` usan `WfpConstants.RPC_C_AUTHN_WINNT` (`10`) y manejan los códigos oficiales SDK (`FWP_E_ALREADY_EXISTS = 0x80320009`). Parada ordenada (`Worker.StopAsync`) siempre ejecuta `CaptivePortalManager.Dispose()` + `RemoveNrptRedirect()` + `Rollback()`.
- **Idempotencia:** las claves fijas (`BaseFilterKeys`, incluidas claves legacy) se borran por clave antes de recrearse dentro de la transacción.
- **Endurecimiento anti-evasión (`ALE_USER_ID` + inbound default-deny):**
  - Salida por `ALE_APP_ID` de `LockSuite.Service.exe` (puertos `53` UDP/TCP, `443` TCP, `80` TCP en V4 y V6) exige **`FWPM_CONDITION_ALE_USER_ID` = `SYSTEM`** (`S-1-5-18`) + ACL NTFS en `{app}\service` restringida a `SYSTEM`/`Administrators` (impide inyección/hollowing desde usuario estándar).
  - DHCPv4 (`68→67`), DHCPv6 (`546→547`) y NTP (`123→123` V4/V6) exigen `ALE_USER_ID` de servicios de sistema (`SY`/`LS`/`NS`) para impedir túneles UDP desde puertos `<1024`.
  - Capas entrantes `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6`: default-deny entrante salvo loopback, DHCP de servicios y (si `AllowLocalNetwork=true`) los 4 rangos privados IPv4 (no incluye CGNAT `100.64.0.0/10` para no abrir tráfico de terceros en redes ISP/VPN).
- **Reglas dinámicas por IP y por puerto:** `AllowIpTemporary(ip, ttl)` y `AllowIpPortTemporary(ip, port, proto, ttl)` unificadas bajo `_rulesLock` con `LookupKey` en `DynamicRuleInfo`, TTL acotado `[180s, 1800s]` en DNS, tope `MaxDynamicRules = 4096` con evicción, y revocación inmediata (`RemoveAllDynamicRules` / `RemoveDynamicRules`) al quitar dominios, desactivar paquetes o finalizar portal cautivo.

### 5.2 Resolutor DNS local, NRPT y Proxy SNI Fase 2 (`DnsResolver.cs`, `DnsConfigurator.cs`, `SniProxy.cs`)
- **Listener exclusivo UDP+TCP `127.0.0.1:53`:** `ExclusiveAddressUse = true` (evita hijacking de puerto y detecta conflictos reales), concurrencia acotada (`SemaphoreSlim(256)` con drenaje en `Stop`/`Dispose`), `SIO_UDP_CONNRESET` desactivado, truncado UDP con `TC=1` respetando EDNS0 y listener paralelo TCP/53 (RFC 1035). Si UDP no enlaza, queda `IsListening=false` y NO aplica NRPT (`IsDnsDown`).
- **Upstreams resilientes, refresco ante cambio de red y códigos correctos:** `1.1.1.1`/`8.8.8.8` + IPv6 (`2606:4700:4700::1111`/`2001:4860:4860::8888`) + fallback a los DNS del adaptador (`CaptureCurrentDnsServers`, filtrando interfaces virtuales). `Worker` escucha `NetworkChange.NetworkAddressChanged` / `NetworkAvailabilityChanged` (serializado, debounce 1.5s) y `CaptivePortalManager.Ended` para actualizar `_fallbackUpstreams`, vaciar cachés y notificar a `UpdateManager`. `QueryUpstreamAsync` usa presupuesto maestro y continúa al siguiente upstream ante `SERVFAIL`/`REFUSED`. Reintento automático TCP/53 ante `TC=1`. Ante fallo de red devuelve **`SERVFAIL` (`RCODE=2`)**; ante queries malformadas devuelve `FORMERR`.
- **Anti-envenenamiento, ECH, IPv6-only y CNAME:** valida `TransactionId`, cadena CNAME multi-pasada (rechaza si algún CNAME cae en bloqueo fijo `IsHardBlocked`), bloquea registros `HTTPS`/`SVCB` (desactiva ECH/QUIC hints con `NODATA`), soporta dominios IPv6-only bajo `SniProxy` (fallback `A -> AAAA -> 127.0.0.1`) y nunca filtra IPs privadas/no solicitadas en respuestas `!useSniProxy`.
- **Fase 2 — Proxy SNI transparente (`SniProxy.cs` en `127.0.0.1:443/80`):** sin descifrar TLS ni instalar CA propia. Cuando está activo (`SniInspectionEnabled=true`), `DnsResolver` devuelve `127.0.0.1` (`AAAA` → `NODATA`) para hosts web (excepto conectividad/NTP/email/STUN en `ShouldUseDirectIp`). `SniProxy` reensambla `ClientHello` multi-registro, rechaza ESNI (`0xFF0E`), `0xFE0D` `inner`/malformado, extensiones `server_name` duplicadas y conexiones sin SNI válido; permite `0xFE0D` `outer` bien formado (GREASE ECH), valida HTTP estricto (`HTTP/1.0` o `1.1`, `Host:` único sin whitespace antes de `:`, URI absoluta coherente, anti-pipelining), resuelve upstream con timeout acotado y anti-SSRF, hace passthrough TCP crudo y drena descargas tras half-close con timeout de inactividad (`30 s`).
- **NRPT fuera de `StartAsync` (`Worker.cs` + `DnsConfigurator.cs`):** `ExecuteAsync` arranca con `Task.Yield()`, corre `ApplyNrptRedirect()` fuera del startup de SCM, `DnsConfigurator` mata inmediatamente procesos `powershell.exe` activos en `BeginShutdown()` y coordina `SetCaptivePortalSuspended` bajo `_nrptLock` (evitando Error 1053, apagados lentos y carreras con portal cautivo).

### 5.3 IPC Named Pipe (`NamedPipeServer.cs` ↔ `LockSuiteClient.cs` ↔ `MainViewModel.cs`)
- **Pipe `LockSuiteServicePipe`:** `IpcEncoding = new UTF8Encoding(false)` (sin BOM), `BoundedPipeLineReader` con límite de **512 KB** por línea (`IpcConstants.MaxRequestLineChars`), máx. 32 clientes simultáneos con anti-spin, timeouts separados (lectura/proceso/escritura) y drenaje ordenado al detener. `LockSuiteClient` verifica propietario `SYSTEM`, `Administrators` o RID `-500` distinguiendo pipe roto durante reinicio del servicio.
- **Los 25 comandos IPC soportados:**
  - Sin auth de tutor: `Ping`, `GetStatus`, `GetConfig`, `GetRecentBlocked`, `Authenticate`, `SetInitialPassword`, `Logout`, `GetTrialStatus`, `DecideTrial`, `StartCaptivePortal`, `EndCaptivePortal`, `SendFeedback`, `CheckForUpdates`.
  - Requieren `SessionToken` válido (`RequireAuth`): `ChangePassword`, `ClearRecentBlocked`, `SaveConfig` (rechaza `"null"` y valida patrones en todo paquete fuera del catálogo), `TogglePack`, `AddDomain`, `AddBlockedDomain`, `RemoveDomain`, `TestWfp` (diagnóstico no destructivo `RunHealthCheck`), `SetLearningMode`, `SetTrial`, `SetAllowLocalNetwork`, `SetSniInspection`.

### 5.4 Seguridad, permisos y endurecimiento de evasión
- **Contraseña (`SecurityManager.cs`):** mínimo 6 caracteres, PBKDF2-SHA256 (100.000 iteraciones, sal 16B) cifrado con DPAPI (`LocalMachine`) en `auth.dat`. Lockout progresivo real (sin resetear contador al vencer lockout): 5 fallos → 60s, 10 → 5 min, 15 → 15 min. Tokens CSPRNG de 256 bits renovables por 15 min.
- **ACL NTFS (`AclHelper.cs` y `.iss`):** `%ProgramData%\LockSuite` y `{app}\service` tienen herencia removida (`/inheritance:r`) y acceso exclusivo a `SYSTEM` y `Administrators`, aplicado siempre en **dos pasos** (`/inheritance:r /grant:r` sin `/T`, seguido de `\*" /reset /T` si hay contenido) para no vaciar la DACL de archivos ya existentes; `PrepareToInstall` y `CurUninstallStepChanged` reparan previamente ACLs de instalaciones `0.6.0–0.6.4`.
- **Auto-update y Feedback (`UpdateManager.cs`, `FeedbackManager.cs`, `UpstreamHttpConnector.cs`):** el servicio (`SYSTEM`) resuelve sus endpoints vía `DnsResolver.ResolveUpstreamIpsAsync` + anti-SSRF sin abrir esos hosts al usuario. `UpdateManager` descarga GitHub (`api.github.com`, `github.com`, `*.githubusercontent.com`) y verifica `SHA256SUMS.txt` antes de ejecutar con `UseShellExecute = false`. `FeedbackManager` envía reportes con captura y diagnóstico (excluyendo `auth.dat`/contraseñas) únicamente al Cloudflare Worker `locksuite-feedback.israel-chueke.workers.dev` (que reenvía vía Resend a `israel.chueke@gmail.com`) con cooldown de 15 s y tope horario de 10 envíos; si el servicio está detenido, `FeedbackDialog` permite exportar un `.zip` local al Escritorio.
- **Safe Boot y Navegadores:** `SafeBoot\Network\LockSuiteService`, DoH `off` en Chrome/Edge/Firefox, `EncryptedClientHelloEnabled = 0` en Chrome/Edge, extensión *"Don't track me Google"* con valor `9051` (sin colisionar con `"1"`), `RunAsInvoker` con PowerShell `-LiteralPath`.

### 5.5 Motor de dominios, Presets y Modo de prueba / Portal cautivo
- **Sintaxis (`DomainMatcher.cs`):** rechaza TLDs sueltos, >75 sufijos públicos multi-parte (incluso tras comodín como `a*.co.il`) e IPs literales puras.
- **Catálogo (`Presets.cs`, 31 IDs / 25 tarjetas de servicio) y `PresetSync.cs`:** `system` ya **no** abre `github.com`/`githubusercontent.com` ni raíces completas de CAs (acotado a subdominios PKI reales); `GoogleCore` ya **no** abre `usercontent.google.com` entero (acotado por app: `drive.usercontent.google.com` en Drive/Docs, `fife.usercontent.google.com` en Fotos y `chat.usercontent.google.com` + `video-downloads.googleusercontent.com` + `drive-thirdparty.googleusercontent.com` + `lh*.google.com` en Google Chat); `mercadopago` ya **no** abre `mercadolibre.com.ar` (usa `=www.mercadolibre.com` + `api.mercadolibre.com` + `mlstatic.com`). `kosher-block` corta buscador, Gemini (`geminiweb-pa.*`, `alkalicore-pa.*`, `appsgenaiserver-pa.*`), proxy web de Traductor (`translate.goog`, `translate.googleusercontent.com`) y Mercado Play (`play.mercadolibre.com.ar`, `play.mercadolibre.com`). Dominios retirados figuran en `LegacyDomains` para migración limpia. `AddDomain` nunca restituye en paquetes de bloqueo.
- **Modo de prueba y Portal cautivo:** `TrialManager` acota `durationMinutes` (`[1, 525600]`) y usa `UseShellExecute = false`. `CaptivePortalManager` abre direcciones locales de gateway/DNS (`AllowIpTemporary`), puerto `53` UDP/TCP hacia DNS públicos entregados por DHCP (`AllowIpPortTemporary`), suspende NRPT y sondea `msftconnecttest.com`/`msftncsi.com` (puerto 80, incluyendo `/redirect` necesario para Telecentro WiFi Calle) siguiendo redirecciones HTTP (`30x`) y HTML (`meta refresh`/JS/cross-host `form`) para abrir puertos `80/443` únicamente en los hosts del portal (plus subdominios hermanos u hosts ya permitidos en lista blanca, excluyendo siempre `IsHardBlocked` y `DisallowedPortalConsumerDomains` como `go.microsoft.com`, `aka.ms`, `msn.com` o `bing.com`), devolviendo `CaptivePortalUrl` al cliente para abrirlo automáticamente y revocando todo en `End`/`Dispose` con limpieza de caché DNS. `ConfigManager` además mantiene una copia automática legible en `dominios-backup.txt` junto a `whitelist.json`.

### 5.6 Rutas en equipo cliente y CLI del servicio (`Program.cs`)
- **Instalación:** `C:\Program Files\LockSuite\{service,ui}` | **Datos protegidos:** `%ProgramData%\LockSuite\{config,logs,updates}`.
- **CLI de `LockSuite.Service.exe`:** `--install`, `--uninstall`, `--start`, `--stop`, `--set-password-file <ruta>`, `--set-trial <min> [prompt|autoremove] [tutorlock]`, `--trial-status`, `--reset-wfp`, `--run` / `--console` / `--test-wfp`.

---

## 6. Comandos rápidos de desarrollo y diagnóstico

```powershell
# Compilar y correr toda la suite de tests (usuario estándar, sin elevación)
& "$env:USERPROFILE\.dotnet\dotnet.exe" test LockSuite.sln -c Release

# Publicar nueva versión (compila, testea, empaqueta, genera SHA256SUMS, commitea, pushea y crea Release)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\publish-release.ps1 -Version "0.6.11" -Notes "Descripcion"

# Verificar release publicado en GitHub
gh release view v0.6.11 --repo Locksuite/Locksuite-Windows

# Diagnóstico / rescate en VM (como Administrador)
sc.exe query LockSuiteService
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'LockSuiteDNS' }
"C:\Program Files\LockSuite\service\LockSuite.Service.exe" --trial-status
"C:\Program Files\LockSuite\service\LockSuite.Service.exe" --reset-wfp
```

---

## 7. Riesgos residuales conocidos y backlog

1. **Firma de código Authenticode:** `UpdateManager` verifica `SHA256SUMS.txt` y restringe descargas a GitHub, pero falta verificar firma Authenticode (`WinVerifyTrust`) cuando se cuente con certificado de firma.
2. **Tráfico SNI fuera de 443/80 y Apps nativas con `AllowLocalNetwork=true`:** protocolos no-HTTP/TLS o tráfico local hacia otro dispositivo con proxy (ej. hotspot del celular) siguen sujetos al alcance inherente de red local si el tutor activa `AllowLocalNetwork`.
3. **Empaquetado offline de la extensión *"Don't track me Google"*:** reduciría la dependencia de `clients2.google.com` / `addons.mozilla.org` en `browser-updates`.
4. **Validación en VM real:** probar el instalador `v0.6.0` (UTF-8, `SniProxy` en `127.0.0.1:443/80`, `ALE_USER_ID`, portal cautivo real, Google Docs *"Insertar imagen → Buscar en la web"*) y verificar actualización automática desde `v0.5.3` → `v0.6.0`.
5. **Límites documentados inherentes:** portales cautivos con login secundario vía JavaScript hacia un tercer dominio ajeno no referenciado en el HTML del redirect inicial; reloj CMOS muy desfasado (W32Time rechaza corregir); reCAPTCHA servido desde `www.google.com/recaptcha` y **Google Localizador (Find Hub)** alojado en `www.google.com/android/find` (`www.google.com` sigue en `kosher-block` para no abrir el buscador).

---

## 8. Historial de versiones y sesiones

| Versión / Fecha | Hito principal |
|---|---|
| `v0.1.0` (2026-10-20/21) | Diseño inicial, Core (`DomainMatcher`, `SniParser`, `WhitelistConfig`), Servicio Windows (WFP, DNS, DPAPI, IPC), UI WPF e instalador Inno Setup. |
| `v0.2.0` (2026-10-21) | Hardening de concurrencia (`PatternSnapshot`, `Interlocked`), WFP idempotente y fail-closed, `UpdateManager`, `publish-release.ps1` y CI/CD (73 tests). |
| `v0.3.0` (2026-10-21) | Modo de prueba (`TrialManager` + `TrialEndedDialog`), menú `RunAsInvoker`, Ayuda/FAQ, verificación SHA-256 obligatoria en auto-update y ACL NTFS. |
| `v0.4.0` (2026-10-21) | Tarjetas "Permitir" por servicio, sintaxis `=host` y `lh*.x.com`, bloqueo fijo `kosher-block`, `PresetSync`, notas en bloqueados (365 tests). |
| `v0.4.1` (2026-10-21) | Fix deadlock BOM en Named Pipe IPC, guard de arranque UI, NRPT condicional si DNS escucha, instalador x64 y `SIO_UDP_CONNRESET` (372 tests). |
| `v0.5.0` (2026-10-27) | Fix crítico de puntero `FWP_VALUE0.uint64` (evitaba caída a modo simulación), hosts PKI/OCSP/CRL, DoH off, portal cautivo, red local, NTP/DHCPv6, flush DNS, desactivar StartupHooks (436 tests). |
| `v0.5.1` (2026-10-31) | Política forzada de extensión *"Don't track me Google"* en Chrome/Edge/Firefox para enlaces `google.com/url` sin abrir Google Search (439 tests). |
| `v0.5.2` (2026-11-03) | Fix de structs WFP x64 (`72B`/`200B`) y GUIDs/constantes del Windows SDK, puertos estrictos en AppID del servicio, anti-envenenamiento DNS y `SafeBoot\Network` (441 tests). |
| `v0.5.3` (2026-11-04) | Migración completa de GitHub y auto-actualizador al repositorio oficial `Locksuite/Locksuite-Windows` + publicación v0.5.3 (441/441 tests). |
| Docs (2026-11-24) | Consolidación de contexto en `CONTEXTO_IA.md` y archivo de documentación histórica en `docs/historial/` (441/441 tests). |
| `v0.6.0` (2026-11-25) | Auditoría integral y cierre de bugs/evasiones: `SniProxy` Fase 2 transparente (`443`/`80`, anti-ECH/SSRF/Host-smuggling), doble sesión WFP + `ALE_USER_ID` + `ALE_AUTH_RECV_ACCEPT` + `depend= BFE`, GitHub aislado en `UpdateManager`, DNS `ExclusiveAddressUse` + TCP/53 + IPv6/DHCP fallback + `SERVFAIL`, IPC anti-squatting + límite 256 KB, lockout progresivo real, UI con bandeja/instancia única/buscador/sesión sincronizada, e instalador UTF-8 + ACL `{app}\service` (546/546 tests). |
| `v0.6.1` (2026-11-25) | Fix crítico WFP en kernel: `FwpmEngineOpen0` ahora usa `RPC_C_AUTHN_WINNT` (`10`) en lugar de `0` (evitaba `ERROR_NOT_SUPPORTED` y caída silenciosa a simulación tras 7.5s de reintentos), códigos oficiales `FWP_E_ALREADY_EXISTS = 0x80320009` / `IsTransientBfeError`, sesión dinámica secundaria solo en `failClosed=true` (con fallback), cierre graceful en `SniProxy` y `forceSimulation: true` en tests para evitar starvation e instalación real en CI elevado (547/547 tests). |
| `v0.6.2` (2026-12-06) | Auditoría en navegador de todos los accesos rápidos y refuerzo kosher: fix login de Mercado Pago (`www.mercadolibre.com`, `api.mercadolibre.com`) + bloqueo de Mercado Play (`play.mercadolibre.com*`) y promoción a tarjeta `IsService`; cierre de `geminiweb-pa.*`/`alkalicore-pa.*` y acotamiento de `usercontent.google.com` (`drive.usercontent.google.com`, `fife.usercontent.google.com`) con migración limpia vía `LegacyDomains`; nuevas tarjetas de servicio para `kore.co.il` (sin publicidad Clicka/Wizzo), Google Docs, Google Keep, Google Meet (con `OpenUrl=meet.google.com/landing` y bypass SNI a IP directa para `turns.goog` y `stun[0-9]*/turn[0-9]*` en `DnsResolver`) y Google Traductor (bloqueando el proxy `translate.goog` / `translate.googleusercontent.com`); refuerzo de Google Fotos y `recaptcha.net` en `prog.co.il` (647/647 tests). |
| `v0.6.3` (2026-12-07) | Cierre de `mercadolibre.com.ar` en Mercado Pago (solo `=www.mercadolibre.com` + `api.mercadolibre.com` + `mlstatic.com`, migrado por `LegacyDomains`) y alta de 13 nuevas tarjetas kosher desactivadas por defecto (`google-calendar`, `google-contacts`, `zoom` con `zoom.us` en `DnsResolver.ShouldUseDirectIp` sin `www.zoom.com`, `sefaria` sin `chat.sefaria.org`, `hebrewbooks`, `alhatorah`, `kolhalashon`, `otzar`, `hebcal`, `myzmanim`, `jdn` sin `advertising.jdn.co.il`/Clicka, `arca` y `mi-argentina` sin portadas públicas). WhatsApp Web y ANSES excluidos (719/719 tests). |
| `v0.6.4` (2026-12-09) | Soporte para Wi-Fi callejeras y portales cautivos en IP pública (caso Telecentro WiFi calle): `Worker` refresca DNS fallback y cachés ante `NetworkChange` (debounce 1.5s) y al finalizar portal cautivo; `DnsResolver` usa timeout acotado (1.2s) en primarios cuando hay fallbacks DHCP, prioriza fallbacks IPv4 antes de primarios IPv6 y promueve temporalmente (3 min) el fallback operativo si `1.1.1.1`/`8.8.8.8` están bloqueados; `WfpManager`/`IWfpManager` agregan `AllowIpPortTemporary` unificada con `LookupKey` en `DynamicRuleInfo` (sin abrir `100.64.0.0/10` permanente en `AllowLocalNetwork`); `CaptivePortalManager` abre DNS públicos en puerto 53 (UDP/TCP) y sondea NCSI (`msftconnecttest.com`/`msftncsi.com`) + redirecciones HTTP/HTML para habilitar 80/443 en los hosts reales del portal sin abrir internet (742/742 tests). |
| `v0.6.5` (2026-12-15) | Fix crítico de instalación y navegación HTTPS real: (1) `LockSuiteSetup.iss` y `AclHelper.cs` aplican ACL NTFS en 2 pasos (`/inheritance:r /grant:r` sin `/T` + `\*" /reset /T`) evitando que `icacls` vacíe la DACL de archivos existentes en `{app}\service` y `%ProgramData%\LockSuite` (`Acceso denegado` incluso para Admin/SYSTEM); además `PrepareToInstall`/`usUninstall` reparan ACLs rotas previas; (2) `SniParser`/`SniProxy` aceptan GREASE ECH (`0xFE0D` `outer` válido enviado por Chrome/Edge/Firefox modernos, manteniendo bloqueados `0xFF0E` ESNI, `0xFE0D` `inner`/malformado y `ClientHello` sin SNI) + `EncryptedClientHelloEnabled=0` en Chrome/Edge y timeout por inactividad tras half-close; (3) `InstallServiceCore`/`StartServiceCore` verifican códigos de `sc.exe` y estado real en SCM con log `cli.log`/`install.log`, y `LockSuiteSetup.iss` valida cada `Exec` y limpia UI/SCM/NRPT en desinstalación; (4) `Worker`/`DnsConfigurator` aplican NRPT en `ExecuteAsync` (25s timeout, reintentos y `BeginShutdown()`, evitando Error 1053 en arranque); (5) `NamedPipeServer` sin `SetOwner`, `SecurityManager.IsPasswordSet` valida tamaño >0, y `MainViewModel` + `WindowsServiceProbe` distinguen servicio no instalado (`ERROR 1060`) vs detenido vs error IPC (760/760 tests). |
| `v0.6.6` (2026-12-16) | Rediseño UI Google/M3 centrada en el usuario y mejoras operativas: (1) `MainWindow` arranca directo en un lanzador limpio de aplicaciones permitidas con buscador e iconos vectoriales (`ServiceVisualRegistry` + `AppShortcutViewModel`) y barra lateral con `Aplicaciones`, `Portal Cautivo`, `Ayuda` y `Configuración` (engranaje que recién solicita contraseña de admin para gestionar apps, bloqueados recientes, backup `.txt` y sistema); (2) acceso directo dual en inicio: `Gmail` y tarjeta destacada `"Abrir Mail si no está abierta la cuenta"` (`https://accounts.google.com/`) para iniciar sesión en Google sin caer en redirección bloqueada a Workspace; (3) nuevo icono de candado `Assets/locksuite.ico` en `.exe`, diálogos, bandeja y setup Inno Setup; (4) `StartCaptivePortal`/`EndCaptivePortal` sin contraseña de admin en `NamedPipeServer`, apertura automática en navegador de `CaptivePortalUrl` o `http://www.msftconnecttest.com/redirect`, soporte `/redirect` para Telecentro WiFi Calle y filtro kosher estricto (`DisallowedPortalConsumerDomains` / `IsBlockedPortalDestination` bloqueando `go.microsoft.com`, `aka.ms`, `msn.com`, `bing.com`, etc.); (5) exportación/importación `.txt` de dominios permitidos y prohibidos (`DomainBackupText`), copia automática en `dominios-backup.txt` vía `ConfigManager` y archivo de referencia en `docs/dominios-copia-seguridad.txt` (767/767 tests). |
| `v0.6.7` (2026-12-16) | Sistema de reporte de errores / feedback integrado y fix kosher de descargas en Google Chat: (1) botón `"Reportar problema"` accesible sin contraseña desde la barra lateral, banners de desconexión/DNS, sección Ayuda y menú de bandeja (`TrayIconHelper`), abriendo `FeedbackDialog` con captura de pantalla DPI-aware automática/retardada (`3 s`), pegado `Ctrl+V`, selección de archivo, compresión adaptativa <= 120 KB (`FeedbackHelper`), diagnóstico automático opcional (sin `auth.dat`/contraseñas) y respaldo `.zip` offline al Escritorio si el servicio no responde; (2) comando IPC `SendFeedback` en `NamedPipeServer`/`LockSuiteClient` y `FeedbackManager` (conector compartido `UpstreamHttpConnector`) que envía vía `SYSTEM` por HTTPS 443 al Cloudflare Worker aislado `locksuite-feedback.israel-chueke.workers.dev` → Resend hacia `israel.chueke@gmail.com` sin abrir dominios al usuario, con cooldown de 15 s y tope horario; (3) Google Chat (`Presets.ChatDomains`) suma `chat.usercontent.google.com`, `drive-thirdparty.googleusercontent.com`, `lh*.google.com` y `video-downloads.googleusercontent.com` para descargar videos y adjuntos manteniendo YouTube (`youtube.googleapis.com`/`googlevideo.com`) bloqueado (786/786 tests). |
| `v0.6.8` (2026-12-16) | Auditoría integral multi-agente y reparación completa de auto-actualizaciones, servicio, núcleo y UI: (1) **Auto-actualización y UI:** `UpdateManager` con `UpdateStatusDto` observable, `InitialDelay=15s`, backoff ante fallos (`30s→4h`), reacción a `NotifyNetworkReady`, defer en portal cautivo, descarga `.part` con timeout por chunk (`45s`), validación HTTPS+redirect+SHA-256 hex, `pending-update.json` y `/LOG=setup-update.log`; comando IPC `CheckForUpdates`, versión unificada en `Directory.Build.props`, controles/banners/botón `"Buscar actualizaciones"` en `Ayuda` y `Sistema`, y relanzamiento fluido de `LockSuite.UI.exe` tras upgrade; `LockSuiteSetup.iss` desactiva temporalmente `sc failure` en `PrepareToInstall`, espera hasta `35s` con `sc query`, agrega `restartreplace` y relanza UI en sesión de usuario si estaba abierta; `publish-release.ps1` y CI evitan carrera de SHA-256 y mojibake UTF-8; (2) **Red/WFP/DNS/SNI/Worker:** `await Task.Yield()` al inicio de `ExecuteAsync` (cierra Error 1053), cancelación inmediata de PowerShell en `BeginShutdown`, suspensión NRPT coordinada con portal cautivo, soporte IPv6-only bajo `SniProxy`, filtrado de IPs privadas en `!useSniProxy`, presupuesto `QueryUpstreamAsync` + fallback en `SERVFAIL`/`REFUSED`, truncado UDP/EDNS0, cierre de fugas de sockets/semáforos en `DnsResolver`/`SniProxy`, anti-pipelining y URI absoluta en `SniProxy`, drenaje `30s`, enumeración en `WfpManager.HardReset` y corrección de carreras con `Rollback`; (3) **Core/Config/Security/Trial/Portal/Feedback:** IDN/Punycode y `TrimEnd('.')` en `DomainMatcher`, refuerzo `CoversKosherBlockedSites` y `KosherBlockDomains`, escape `\#`/`\|` y preservación de packs desactivados en `DomainBackupText`, clone-before-write y recuperación desde `dominios-backup.txt` en `ConfigManager`, sesión `SecurityManager.ValidateSession` con `TryUpdate`, rollback de `TrialManager.Decided` si falta/falla `unins000.exe`, NRPT fuera de `_lock` y cierre de `<form action>`/`200 OK` HTML/anti-SSRF en `CaptivePortalManager`, y sanitización PII + logs recientes en `FeedbackManager`; (4) **UI WPF:** fix crashes modales de `FeedbackDialog` (`ShowWindow` Win32 + `Ctrl+V` + bloqueo durante envío), `OnClosing` a bandeja + `EventWaitHandle` para segunda instancia, manejadores globales de excepciones, preservación de `TwoWay Binding` y `<Expander>`s, sincronización de sesión 15 min, hora local `UtcToLocal` y `SizeToContent` en diálogos (993/993 tests). |
| `v0.6.9` (2026-12-16) | Mejoras de UX en `LockSuite.UI` para prueba real del auto-actualizador: atajo `Ctrl+F` para enfocar los buscadores (`TxtUserSearch`/`TxtPackSearch`) con tooltip indicador, tooltip dinámico con versión y estado real en el ícono de bandeja (`TrayTooltipText` con deduplicación en `TrayIconHelper`), y visualización de la última hora de comprobación de actualizaciones (`UpdateLastCheckText`) en la vista `Ayuda` (993/993 tests). |
| `v0.6.10` (2026-12-16) | Fix crítico en `LockSuiteSetup.iss` para auto-actualizaciones silenciosas (`/VERYSILENT`): `ShouldSkipPage` omite `PwPage`/`TrialOptPage`/`TrialHoursPage` en modo silencioso, `NextButtonClick` retorna inmediatamente con `WizardSilent` y `InitializeSetup` protege su `MsgBox` con `not WizardSilent`, evitando que el instalador quede colgado en sesión 0 mostrando `"Ingrese una contrasena maestra."` (993/993 tests). |
| `v0.6.11` (2026-12-16) | Fix en `MainViewModel.RefreshDataAsync`: asigna `IsDnsListening`, `IsWfpActive`, `IsSimulationMode`, `CaptivePortalActive`, etc. antes de `IsConnected = true` para evitar que `IsDnsDown` (`_isConnected && !_isDnsListening`) dispare una falsa notificación *"Resolutor DNS detenido — El puerto 53 está ocupado por otro programa"* al conectar (993/993 tests). |

---

## 9. Próximo paso

1. En la PC cliente: destrabar el intento previo de `0.6.9` si sigue colgado (matando `LockSuiteSetup*`, borrando `pending-update.json` y reiniciando `LockSuiteService`) y verificar que actualice automáticamente a `v0.6.11` sin notificaciones falsas de puerto 53 y mostrando `v0.6.11`, el tooltip en bandeja, `Ctrl+F` y la última comprobación en `Ayuda`.
2. Probar en VM real el instalador `v0.6.9`: cambio de red / portal cautivo HTML directo, Google Chat descarga de videos, reporte con captura retardada 3s (`FeedbackDialog`) y modo de prueba (`prompt` y `autoremove`).
3. A mediano plazo: verificar firma Authenticode en `UpdateManager` cuando se cuente con certificado de firma, y empaquetado offline de la extensión del navegador.
