; Script de instalacion Inno Setup para LockSuite Windows
; Version 0.3.0 - Filtro por lista blanca para Windows 11
;
; Publicacion esperada (self-contained, sin dependencia de .NET en el equipo destino):
;   dotnet publish src\LockSuite.Service -c Release -r win-x64 --self-contained true -o installer\publish\service
;   dotnet publish src\LockSuite.UI      -c Release -r win-x64 --self-contained true -o installer\publish\ui
; Luego compilar este script con ISCC.

#define MyAppName "LockSuite Windows"
#define MyAppVersion "0.6.7"
#define MyAppPublisher "LockSuite Community"
#define MyAppURL "https://github.com/Locksuite/Locksuite-Windows"
#define MyAppExeName "LockSuite.UI.exe"
#define MyServiceExeName "LockSuite.Service.exe"

[Setup]
AppId={{C6044738-B605-4DE8-BC21-E8FE6892540B}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\LockSuite
DefaultGroupName=LockSuite
DisableProgramGroupPage=yes
PrivilegesRequired=admin
; Los binarios son win-x64: instalar en modo 64 bits (C:\Program Files, registro nativo) en vez del
; modo 32 bits por defecto de Inno (que los dejaba en "Program Files (x86)").
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\bin\installer
OutputBaseFilename=LockSuiteSetup-{#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\src\LockSuite.UI\Assets\locksuite.ico
UninstallDisplayIcon={app}\ui\{#MyAppExeName}
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "ctxinstalluser"; Description: "Agregar al menu contextual la opcion ""Instalar en mi usuario (sin administrador)"" para archivos .exe"; GroupDescription: "Opciones avanzadas:"

[Files]
; Binarios del Servicio Windows (publicados self-contained)
Source: "publish\service\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs
; Binarios de la Interfaz Grafica (publicados self-contained)
Source: "publish\ui\*"; DestDir: "{app}\ui"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{app}\service"; Permissions: system-full admins-full
Name: "{commonappdata}\LockSuite"; Permissions: system-full admins-full
Name: "{commonappdata}\LockSuite\config"; Permissions: system-full admins-full
Name: "{commonappdata}\LockSuite\logs"; Permissions: system-full admins-full
Name: "{commonappdata}\LockSuite\updates"; Permissions: system-full admins-full

[Registry]
; Menu contextual (RunAsInvoker): permite al usuario estandar instalar en su carpeta personal
; los instaladores .exe que piden admin sin necesitarlo, sin el cartel de UAC. No otorga admin
; (hace lo contrario: fuerza ejecucion SIN elevacion). Se crea solo si el tutor marca la tarea.
Root: HKCR; Subkey: "exefile\shell\LockSuiteAsInvoker"; ValueType: string; ValueName: ""; ValueData: "Instalar en mi usuario (sin administrador)"; Flags: uninsdeletekey; Tasks: ctxinstalluser
Root: HKCR; Subkey: "exefile\shell\LockSuiteAsInvoker"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\ui\{#MyAppExeName}"; Tasks: ctxinstalluser
Root: HKCR; Subkey: "exefile\shell\LockSuiteAsInvoker\command"; ValueType: string; ValueName: ""; ValueData: "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command ""$env:__COMPAT_LAYER='RUNASINVOKER'; Start-Process -LiteralPath ([Environment]::GetCommandLineArgs()[-1])"" ""%1"""; Tasks: ctxinstalluser

; --- Proteccion de Modo Seguro con funciones de red (Safe Mode with Networking) ---
; Registra LockSuiteService para que Windows Service Control Manager lo inicie tambien en Modo Seguro.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\SafeBoot\Network\LockSuiteService"; ValueType: string; ValueName: ""; ValueData: "Service"; Flags: uninsdeletekey

; --- Desactivar el "DNS seguro" (DoH) de los navegadores por directiva (caso 2.4) ---
; Sin esto, Chrome/Edge/Firefox pueden resolver nombres por su cuenta (DNS-over-HTTPS) salteandose
; el resolutor local de LockSuite: los sitios permitidos fallan con ERR_NAME_NOT_RESOLVED y el modo
; aprendizaje no registra nada. Estas directivas fuerzan a usar el DNS de Windows (el de LockSuite).
; Se quitan al desinstalar (uninsdeletevalue), dejando el navegador como estaba.
Root: HKLM; Subkey: "SOFTWARE\Policies\Google\Chrome"; ValueType: string; ValueName: "DnsOverHttpsMode"; ValueData: "off"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Microsoft\Edge"; ValueType: string; ValueName: "DnsOverHttpsMode"; ValueData: "off"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Google\Chrome"; ValueType: dword; ValueName: "EncryptedClientHelloEnabled"; ValueData: "0"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Microsoft\Edge"; ValueType: dword; ValueName: "EncryptedClientHelloEnabled"; ValueData: "0"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"; ValueType: dword; ValueName: "Enabled"; ValueData: "0"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"; ValueType: dword; ValueName: "Locked"; ValueData: "1"; Flags: uninsdeletevalue uninsdeletekeyifempty

; --- Limpieza automatica de enlaces de rastreo y redireccionadores (google.com/url) ---
; Google envuelve los enlaces compartidos en Google Chat, Gmail, etc. en 'google.com/url?q=...'.
; Al bloquear google.com para impedir el buscador y Gemini, esos enlaces quedan bloqueados.
; Esta directiva instala de forma silenciosa la extension de codigo abierto "Don't track me Google"
; (de Rob Wu, equipo Chromium/Mozilla) en Chrome, Edge y Firefox, la cual desenvuelve los enlaces al instante
; permitiendo abrir directamente el destino (ej. Google Drive) sin pasar por el buscador de Google.
Root: HKLM; Subkey: "SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist"; ValueType: string; ValueName: "9051"; ValueData: "gdbofhhdmcladcmmfjolgndfkpobecpg;https://clients2.google.com/service/update2/crx"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Microsoft\Edge"; ValueType: dword; ValueName: "ControlDefaultStateOfAllowExtensionFromOtherStoresSettingEnabled"; ValueData: "1"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"; ValueType: string; ValueName: "9051"; ValueData: "gdbofhhdmcladcmmfjolgndfkpobecpg;https://clients2.google.com/service/update2/crx"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Mozilla\Firefox\Extensions\Install"; ValueType: string; ValueName: "9051"; ValueData: "https://addons.mozilla.org/firefox/downloads/latest/dont-track-me-google1/latest.xpi"; Flags: uninsdeletevalue

[Icons]
Name: "{autoprograms}\LockSuite"; Filename: "{app}\ui\{#MyAppExeName}"
Name: "{autodesktop}\LockSuite"; Filename: "{app}\ui\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; La instalacion/arranque del servicio, el set de contrasena y el modo de prueba se hacen en
; [Code] (ssPostInstall) para controlar el orden. Aqui solo se abre la interfaz al terminar.
; La interfaz se abre con el usuario que ejecuto el instalador (runasoriginaluser), NO elevada:
; una ventana WPF lanzada con el token de administrador desde el instalador puede quedar sin mostrarse.
Filename: "{app}\ui\{#MyAppExeName}"; Description: "{cm:LaunchProgram,LockSuite}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; Detiene, desinstala el servicio y limpia filtros WFP + NRPT antes de borrar archivos.
Filename: "{app}\service\{#MyServiceExeName}"; Parameters: "--stop"; RunOnceId: "StopLockSuiteService"; Flags: runhidden
Filename: "{app}\service\{#MyServiceExeName}"; Parameters: "--uninstall"; RunOnceId: "UninstallLockSuiteService"; Flags: runhidden
Filename: "{app}\service\{#MyServiceExeName}"; Parameters: "--reset-wfp"; RunOnceId: "ResetLockSuiteWfp"; Flags: runhidden

[UninstallDelete]
; "Borra todo": elimina la config (lista blanca, auth, trial) al desinstalar.
Type: filesandordirs; Name: "{commonappdata}\LockSuite"

[Code]
var
  PwPage: TInputQueryWizardPage;
  TrialOptPage: TInputOptionWizardPage;
  TrialHoursPage: TInputQueryWizardPage;

procedure InitializeWizard;
begin
  PwPage := CreateInputQueryPage(wpSelectTasks,
    'Contrasena del tutor',
    'Defina la contrasena maestra de LockSuite',
    'Esta contrasena la usara el tutor/administrador para modificar la lista blanca de dominios.' + #13#10 +
    'El usuario estandar del equipo NO debe conocerla.' + #13#10#13#10 +
    'IMPORTANTE: guardela en un lugar seguro. Sin ella no se podran cambiar los filtros ni permitir nuevos sitios.');
  PwPage.Add('Contrasena maestra:', True);
  PwPage.Add('Repetir contrasena:', True);

  TrialOptPage := CreateInputOptionPage(PwPage.ID,
    'Modo de prueba (opcional)',
    'Probar LockSuite por un tiempo antes de dejarlo permanente',
    'Si activa el modo de prueba, LockSuite funcionara durante el tiempo que elija y, al terminar, ' +
    'preguntara si desea conservarlo o quitarlo por completo. Si no activa nada, se instala de forma permanente.',
    False, False);
  TrialOptPage.Add('Activar modo de prueba');
  TrialOptPage.Add('Al terminar, quitar automaticamente sin preguntar (prueba descartable)');
  TrialOptPage.Add('Pedir la contrasena del tutor para poder quitarlo al terminar');
  TrialOptPage.Values[0] := False;
  TrialOptPage.Values[1] := False;
  TrialOptPage.Values[2] := False;

  TrialHoursPage := CreateInputQueryPage(TrialOptPage.ID,
    'Duracion de la prueba',
    'Solo aplica si activo el modo de prueba',
    'Ingrese la duracion de la prueba en horas (entre 1 y 96). Por defecto: 24.');
  TrialHoursPage.Add('Horas:', False);
  TrialHoursPage.Values[0] := '24';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  h: Integer;
begin
  Result := True;
  if CurPageID = PwPage.ID then
  begin
    if PwPage.Values[0] = '' then
    begin
      MsgBox('Ingrese una contrasena maestra.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if Length(PwPage.Values[0]) < 6 then
    begin
      MsgBox('La contrasena debe tener al menos 6 caracteres.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if PwPage.Values[0] <> PwPage.Values[1] then
    begin
      MsgBox('Las contrasenas no coinciden.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end
  else if CurPageID = TrialHoursPage.ID then
  begin
    if TrialOptPage.Values[0] then
    begin
      h := StrToIntDef(TrialHoursPage.Values[0], -1);
      if (h < 1) or (h > 96) then
      begin
        MsgBox('La duracion de la prueba debe ser un numero entre 1 y 96 horas.', mbError, MB_OK);
        Result := False;
        Exit;
      end;
    end;
  end;
end;

procedure AppendInstallLog(const Msg: String);
var
  logDir, logFile, line: String;
begin
  try
    logDir := ExpandConstant('{commonappdata}\LockSuite\logs');
    ForceDirectories(logDir);
    logFile := logDir + '\install.log';
    line := GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':') + ' ' + Msg + #13#10;
    SaveStringToFile(logFile, Utf8Encode(line), True);
  except
  end;
end;

function DirectoryHasEntries(const Dir: String): Boolean;
var
  FindRec: TFindRec;
begin
  Result := False;
  if not DirExists(Dir) then Exit;
  if FindFirst(Dir + '\*', FindRec) then
  begin
    try
      repeat
        if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
        begin
          Result := True;
          Break;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

{ Aplica ACL restrictiva (solo SYSTEM y Administradores) en DOS pasos:
  1) /inheritance:r + /grant:r SIN /T sobre la carpeta raiz
  2) \*" /reset /T si la carpeta contiene elementos, para que hereden la ACL (en Windows,
     combinar /inheritance:r + /grant:r + /T en un solo comando vacia la DACL de archivos existentes). }
function ApplyRestrictedAcl(const Dir: String): Boolean;
var
  icaclsExe: String;
  rc: Integer;
  ok1, ok2: Boolean;
begin
  Result := False;
  if not DirExists(Dir) then Exit;
  icaclsExe := ExpandConstant('{sys}\icacls.exe');

  ok1 := Exec(icaclsExe, '"' + Dir + '" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendInstallLog('ACL paso 1 (' + Dir + '): exec=' + IntToStr(Ord(ok1)) + ' rc=' + IntToStr(rc));
  if (not ok1) or (rc <> 0) then Exit;

  if DirectoryHasEntries(Dir) then
  begin
    ok2 := Exec(icaclsExe, '"' + Dir + '\*" /reset /T', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendInstallLog('ACL paso 2 (' + Dir + '\* /reset /T): exec=' + IntToStr(Ord(ok2)) + ' rc=' + IntToStr(rc));
    if (not ok2) or (rc <> 0) then Exit;
  end;

  Result := True;
end;

procedure RepairExistingAcls();
var
  svcDir, dataDir, icaclsExe: String;
  rc: Integer;
begin
  icaclsExe := ExpandConstant('{sys}\icacls.exe');
  svcDir := ExpandConstant('{app}\service');
  if DirectoryHasEntries(svcDir) then
  begin
    Exec(icaclsExe, '"' + svcDir + '\*" /reset /T', '', SW_HIDE, ewWaitUntilTerminated, rc);
  end;
  dataDir := ExpandConstant('{commonappdata}\LockSuite');
  if DirectoryHasEntries(dataDir) then
  begin
    Exec(icaclsExe, '"' + dataDir + '\*" /reset /T', '', SW_HIDE, ewWaitUntilTerminated, rc);
  end;
end;

procedure StopUiProcesses();
var
  taskkillExe: String;
  rc: Integer;
begin
  taskkillExe := ExpandConstant('{sys}\taskkill.exe');
  if Exec(taskkillExe, '/IM LockSuite.UI.exe', '', SW_HIDE, ewWaitUntilTerminated, rc) and (rc = 0) then
  begin
    Sleep(400);
  end;
  Exec(taskkillExe, '/F /IM LockSuite.UI.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Sleep(300);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  svc, tmp, action, extra, installLogHint: String;
  rc, hours, minutes: Integer;
  ok, installOk: Boolean;
begin
  if CurStep = ssPostInstall then
  begin
    svc := ExpandConstant('{app}\service\{#MyServiceExeName}');
    installLogHint := ExpandConstant('{commonappdata}\LockSuite\logs\install.log');
    AppendInstallLog('--- Inicio ssPostInstall v{#MyAppVersion} ---');

    { 0) Asegurar permisos NTFS de ProgramData\LockSuite y carpeta de servicio en 2 pasos seguros }
    if not ApplyRestrictedAcl(ExpandConstant('{commonappdata}\LockSuite')) then
      AppendInstallLog('ADVERTENCIA: fallo ApplyRestrictedAcl en ProgramData\LockSuite');
    if not ApplyRestrictedAcl(ExpandConstant('{app}\service')) then
    begin
      AppendInstallLog('ERROR: fallo ApplyRestrictedAcl en {app}\service');
      if not WizardSilent then
        MsgBox('Advertencia: no se pudieron ajustar los permisos de la carpeta del servicio. Revise ' + installLogHint, mbError, MB_OK);
    end;

    { 1) Fijar la contrasena maestra del tutor. Solo si se ingreso (en modo silencioso,
         p. ej. una auto-actualizacion, no hay pagina y Values[0] queda vacio: no se toca). }
    if PwPage.Values[0] <> '' then
    begin
      tmp := ExpandConstant('{tmp}\lsinit.txt');
      if SaveStringToFile(tmp, Utf8Encode(PwPage.Values[0]), False) then
      begin
        ok := Exec(svc, '--set-password-file "' + tmp + '"', '', SW_HIDE, ewWaitUntilTerminated, rc);
        DeleteFile(tmp);
        AppendInstallLog('--set-password-file: exec=' + IntToStr(Ord(ok)) + ' rc=' + IntToStr(rc));
        if (not ok) or (rc <> 0) then
        begin
          if not WizardSilent then
            MsgBox('No se pudo guardar la contrasena maestra inicial (codigo ' + IntToStr(rc) + '). Podra definirla luego desde la aplicacion.', mbError, MB_OK);
        end;
      end
      else
      begin
        AppendInstallLog('ERROR: no se pudo crear archivo temporal de contrasena');
        if not WizardSilent then
          MsgBox('No se pudo escribir el archivo temporal de contrasena. Podra definirla luego desde la aplicacion.', mbError, MB_OK);
      end;
    end;

    { 2) Configurar el modo de prueba ANTES de iniciar el servicio, para que lo lea al arrancar.
         En modo silencioso Values[0]=False, por lo que una auto-actualizacion NO reinicia la prueba. }
    if TrialOptPage.Values[0] then
    begin
      hours := StrToIntDef(TrialHoursPage.Values[0], 24);
      if hours < 1 then hours := 1;
      if hours > 96 then hours := 96;
      minutes := hours * 60;
      if TrialOptPage.Values[1] then action := 'autoremove' else action := 'prompt';
      if TrialOptPage.Values[2] then extra := ' tutorlock' else extra := '';
      ok := Exec(svc, '--set-trial ' + IntToStr(minutes) + ' ' + action + extra, '', SW_HIDE, ewWaitUntilTerminated, rc);
      AppendInstallLog('--set-trial: exec=' + IntToStr(Ord(ok)) + ' rc=' + IntToStr(rc));
      if ((not ok) or (rc <> 0)) and (not WizardSilent) then
        MsgBox('No se pudo configurar el modo de prueba (codigo ' + IntToStr(rc) + ').', mbError, MB_OK);
    end;

    { 3) Registrar e iniciar el servicio de filtrado (--install es idempotente en upgrades) }
    ok := Exec(svc, '--install', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendInstallLog('--install: exec=' + IntToStr(Ord(ok)) + ' rc=' + IntToStr(rc));
    installOk := ok and (rc = 0);
    if not installOk then
    begin
      if not WizardSilent then
        MsgBox('No se pudo registrar el servicio LockSuiteService (exec=' + IntToStr(Ord(ok)) + ', codigo=' + IntToStr(rc) + ').' + #13#10#13#10 +
               'Revise ' + installLogHint + ' y ejecute el instalador como Administrador.', mbCriticalError, MB_OK);
      Exit;
    end;

    ok := Exec(svc, '--start', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendInstallLog('--start: exec=' + IntToStr(Ord(ok)) + ' rc=' + IntToStr(rc));
    { 1056 = ERROR_SERVICE_ALREADY_RUNNING }
    if (not ok) or ((rc <> 0) and (rc <> 1056)) then
    begin
      if not WizardSilent then
        MsgBox('El servicio se registro, pero no pudo iniciarse (exec=' + IntToStr(Ord(ok)) + ', codigo=' + IntToStr(rc) + ').' + #13#10#13#10 +
               'Revise ' + installLogHint + ' o el Visor de Eventos de Windows.', mbCriticalError, MB_OK);
    end;
  end;
end;

function WaitServiceStoppedOnce(): Boolean;
var
  psExe: String;
  rc: Integer;
begin
  psExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  Result := Exec(psExe,
    '-NoProfile -WindowStyle Hidden -Command "for ($i = 0; $i -lt 30; $i++) { $s = Get-Service -Name ''LockSuiteService'' -ErrorAction SilentlyContinue; if ($null -eq $s -or $s.Status -eq ''Stopped'') { exit 0 }; Start-Sleep -Milliseconds 500 }; exit 1"',
    '', SW_HIDE, ewWaitUntilTerminated, rc) and (rc = 0);
end;

{ En una actualizacion, reparar ACLs previas (por si venian rotas de v0.6.0-0.6.4), detener
  el servicio y cerrar la GUI ANTES de copiar archivos, para poder sobrescribir los binarios.
  En una instalacion limpia estos comandos son inofensivos. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  scExe, taskkillExe: String;
  rc: Integer;
begin
  Result := '';
  NeedsRestart := False;
  scExe := ExpandConstant('{sys}\sc.exe');
  taskkillExe := ExpandConstant('{sys}\taskkill.exe');

  RepairExistingAcls();
  Exec(scExe, 'stop LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc);
  if not WaitServiceStoppedOnce() then
  begin
    Exec(taskkillExe, '/F /IM LockSuite.Service.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
    Sleep(500);
  end;
  StopUiProcesses();
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  scExe, psExe: String;
  rc: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopUiProcesses();
    RepairExistingAcls();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    { Limpieza de respaldo por si LockSuite.Service.exe no pudo ejecutarse durante UninstallRun }
    scExe := ExpandConstant('{sys}\sc.exe');
    psExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
    Exec(scExe, 'stop LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc);
    Exec(scExe, 'delete LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc);
    Exec(psExe, '-NoProfile -WindowStyle Hidden -Command "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq ''LockSuiteDNS'' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"', '', SW_HIDE, ewWaitUntilTerminated, rc);
  end;
end;

{ Verificacion previa de Windows 10/11 }
function InitializeSetup(): Boolean;
var
  Version: TWindowsVersion;
begin
  GetWindowsVersionEx(Version);
  if Version.Major < 10 then
  begin
    MsgBox('LockSuite requiere Windows 10 o Windows 11 para operar con Windows Filtering Platform.', mbCriticalError, MB_OK);
    Result := False;
    Exit;
  end;
  Result := True;
end;
