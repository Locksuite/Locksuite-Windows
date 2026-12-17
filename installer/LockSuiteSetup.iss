; Script de instalacion Inno Setup para LockSuite Windows
; Version 0.3.0 - Filtro por lista blanca para Windows 11
;
; Publicacion esperada (self-contained, sin dependencia de .NET en el equipo destino):
;   dotnet publish src\LockSuite.Service -c Release -r win-x64 --self-contained true -o installer\publish\service
;   dotnet publish src\LockSuite.UI      -c Release -r win-x64 --self-contained true -o installer\publish\ui
; Luego compilar este script con ISCC.

#define MyAppName "LockSuite Windows"
#define MyAppVersion "0.6.13"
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
Source: "publish\service\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs restartreplace
; Binarios de la Interfaz Grafica (publicados self-contained)
Source: "publish\ui\*"; DestDir: "{app}\ui"; Flags: ignoreversion recursesubdirs createallsubdirs restartreplace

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
; (de Rob Wu, equipo Chromium/Mozilla) en Chrome, Brave y Firefox, la cual desenvuelve los enlaces al instante
; permitiendo abrir directamente el destino (ej. Google Drive) sin pasar por el buscador de Google.
; En Edge domiestico sin dominio AD, ExtensionInstallForcelist ignora clients2.google.com y marca advertencia en edge://policy,
; por lo que limpiamos cualquier entrada heredada en Edge para la ranura 9051.
Root: HKLM; Subkey: "SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist"; ValueType: string; ValueName: "9051"; ValueData: "gdbofhhdmcladcmmfjolgndfkpobecpg;https://clients2.google.com/service/update2/crx"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist"; ValueType: string; ValueName: "9051"; ValueData: "gdbofhhdmcladcmmfjolgndfkpobecpg;https://clients2.google.com/service/update2/crx"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Microsoft\Edge"; ValueType: dword; ValueName: "ControlDefaultStateOfAllowExtensionFromOtherStoresSettingEnabled"; ValueData: "1"; Flags: uninsdeletevalue
Root: HKLM; Subkey: "SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"; ValueType: none; ValueName: "9051"; Flags: deletevalue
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
; --uninstall detiene el servicio, espera a que termine, lo elimina de SCM y limpia filtros WFP + NRPT.
Filename: "{app}\service\{#MyServiceExeName}"; Parameters: "--uninstall"; RunOnceId: "UninstallLockSuiteService"; Flags: runhidden

[UninstallDelete]
; "Borra todo": elimina la config (lista blanca, auth, trial) al desinstalar.
Type: filesandordirs; Name: "{commonappdata}\LockSuite"

[Code]
var
  PwPage: TInputQueryWizardPage;
  TrialOptPage: TInputOptionWizardPage;
  TrialHoursPage: TInputQueryWizardPage;
  UiWasRunning: Boolean;
  ServiceExistedBefore: Boolean;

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

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if WizardSilent and ((PageID = PwPage.ID) or (PageID = TrialOptPage.ID) or (PageID = TrialHoursPage.ID)) then
    Result := True;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  h: Integer;
begin
  Result := True;
  if WizardSilent then Exit;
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

function IsProcessRunning(const ImageName: String): Boolean;
var
  cmdExe, tasklistExe, outFile: String;
  rc: Integer;
  rawOut: AnsiString;
begin
  Result := False;
  cmdExe := ExpandConstant('{sys}\cmd.exe');
  tasklistExe := ExpandConstant('{sys}\tasklist.exe');
  outFile := ExpandConstant('{tmp}\ls_tl.txt');
  DeleteFile(outFile);
  if Exec(cmdExe, '/c ""' + tasklistExe + '" /FI "IMAGENAME eq ' + ImageName + '" /NH /FO CSV > "' + outFile + '" 2>&1"', '', SW_HIDE, ewWaitUntilTerminated, rc) then
  begin
    if LoadStringFromFile(outFile, rawOut) then
    begin
      Result := Pos('"' + LowerCase(ImageName) + '"', LowerCase(String(rawOut))) > 0;
    end;
  end;
  DeleteFile(outFile);
end;

function WaitProcessExited(const ImageName: String; TimeoutMs: Integer): Boolean;
var
  elapsed: Integer;
begin
  elapsed := 0;
  while IsProcessRunning(ImageName) and (elapsed < TimeoutMs) do
  begin
    Sleep(250);
    elapsed := elapsed + 250;
  end;
  Result := not IsProcessRunning(ImageName);
end;

function TryOpenExclusive(const FilePath: String): Boolean;
var
  fs: TFileStream;
begin
  Result := False;
  try
    fs := TFileStream.Create(FilePath, fmOpenReadWrite or fmShareExclusive);
    try
      Result := True;
    finally
      fs.Free;
    end;
  except
    Result := False;
  end;
end;

function WaitFileUnlocked(const FilePath, ProcessName: String; TimeoutMs: Integer): Boolean;
var
  taskkillExe: String;
  elapsed, rc: Integer;
begin
  Result := True;
  if not FileExists(FilePath) then Exit;

  taskkillExe := ExpandConstant('{sys}\taskkill.exe');
  elapsed := 0;
  while elapsed < TimeoutMs do
  begin
    if TryOpenExclusive(FilePath) then
    begin
      Result := True;
      Exit;
    end;
    if (ProcessName <> '') and IsProcessRunning(ProcessName) then
    begin
      Exec(taskkillExe, '/F /IM ' + ProcessName, '', SW_HIDE, ewWaitUntilTerminated, rc);
    end;
    Sleep(250);
    elapsed := elapsed + 250;
  end;
  Result := False;
end;

function IsServiceInstalled(): Boolean;
var
  scExe: String;
  rc: Integer;
begin
  scExe := ExpandConstant('{sys}\sc.exe');
  Result := Exec(scExe, 'query LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc) and (rc = 0);
end;

procedure RestoreServiceFailureRecovery();
var
  scExe: String;
  rc: Integer;
begin
  scExe := ExpandConstant('{sys}\sc.exe');
  Exec(scExe, 'failure LockSuiteService reset= 86400 actions= restart/5000/restart/5000/restart/5000', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendInstallLog('RestoreServiceFailureRecovery (failure): rc=' + IntToStr(rc));
  Exec(scExe, 'failureflag LockSuiteService 1', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendInstallLog('RestoreServiceFailureRecovery (failureflag): rc=' + IntToStr(rc));
end;

function WaitServiceRunning(TimeoutSec: Integer): Boolean;
var
  cmdExe, scExe, outFile, upperOut: String;
  i, maxIter, rc: Integer;
  rawOut: AnsiString;
begin
  Result := False;
  cmdExe := ExpandConstant('{sys}\cmd.exe');
  scExe := ExpandConstant('{sys}\sc.exe');
  outFile := ExpandConstant('{tmp}\ls_scq_run.txt');
  maxIter := TimeoutSec * 2;
  if maxIter < 1 then maxIter := 1;

  for i := 1 to maxIter do
  begin
    DeleteFile(outFile);
    Exec(cmdExe, '/c ""' + scExe + '" query LockSuiteService > "' + outFile + '" 2>&1"', '', SW_HIDE, ewWaitUntilTerminated, rc);
    if LoadStringFromFile(outFile, rawOut) then
    begin
      upperOut := UpperCase(String(rawOut));
      if Pos('RUNNING', upperOut) > 0 then
      begin
        DeleteFile(outFile);
        Result := True;
        Exit;
      end;
    end;
    Sleep(500);
  end;

  DeleteFile(outFile);
end;

procedure LogServiceQueryState(const Prefix: String);
var
  cmdExe, scExe, outFile: String;
  rc: Integer;
  rawOut: AnsiString;
begin
  cmdExe := ExpandConstant('{sys}\cmd.exe');
  scExe := ExpandConstant('{sys}\sc.exe');
  outFile := ExpandConstant('{tmp}\ls_scq_diag.txt');
  DeleteFile(outFile);
  Exec(cmdExe, '/c ""' + scExe + '" query LockSuiteService > "' + outFile + '" 2>&1"', '', SW_HIDE, ewWaitUntilTerminated, rc);
  if LoadStringFromFile(outFile, rawOut) then
  begin
    AppendInstallLog(Prefix + ' (rc=' + IntToStr(rc) + '): ' + Trim(String(rawOut)));
  end
  else
  begin
    AppendInstallLog(Prefix + ' (rc=' + IntToStr(rc) + ', sin salida).');
  end;
  DeleteFile(outFile);
end;

procedure RepairExistingAcls();
var
  svcDir, dataDir: String;
  okSvc, okData: Boolean;
begin
  svcDir := ExpandConstant('{app}\service');
  if DirExists(svcDir) then
  begin
    okSvc := ApplyRestrictedAcl(svcDir);
    AppendInstallLog('RepairExistingAcls (' + svcDir + '): ok=' + IntToStr(Ord(okSvc)));
  end;
  dataDir := ExpandConstant('{commonappdata}\LockSuite');
  if DirExists(dataDir) then
  begin
    okData := ApplyRestrictedAcl(dataDir);
    AppendInstallLog('RepairExistingAcls (' + dataDir + '): ok=' + IntToStr(Ord(okData)));
  end;
end;

procedure StopUiProcesses();
var
  taskkillExe: String;
  rc: Integer;
  exited: Boolean;
begin
  if not IsProcessRunning('LockSuite.UI.exe') then
  begin
    AppendInstallLog('StopUiProcesses: LockSuite.UI.exe no esta en ejecucion.');
    Exit;
  end;

  taskkillExe := ExpandConstant('{sys}\taskkill.exe');
  Exec(taskkillExe, '/IM LockSuite.UI.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendInstallLog('StopUiProcesses (cierre ordenado): rc=' + IntToStr(rc));
  exited := WaitProcessExited('LockSuite.UI.exe', 3000);
  if not exited then
  begin
    Exec(taskkillExe, '/F /IM LockSuite.UI.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
    exited := WaitProcessExited('LockSuite.UI.exe', 5000);
    AppendInstallLog('StopUiProcesses (/F): rc=' + IntToStr(rc) + ' exited=' + IntToStr(Ord(exited)));
  end;
end;

procedure RelaunchUiForActiveUser(const UiExePath: String);
var
  psExe, psCmd, escapedUi: String;
  rc: Integer;
begin
  if not FileExists(UiExePath) then
  begin
    AppendInstallLog('RelaunchUiForActiveUser: no existe ' + UiExePath);
    Exit;
  end;

  escapedUi := UiExePath;
  StringChangeEx(escapedUi, '''', '''''', True);

  psExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  psCmd :=
    '$q = [char]34; ' +
    '$ui = ''' + escapedUi + '''; ' +
    '$u = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName; ' +
    'if ([string]::IsNullOrWhiteSpace($u)) { ' +
    '  $exp = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq ''explorer.exe'' } | Select-Object -First 1; ' +
    '  if ($exp) { $o = Invoke-CimMethod -InputObject $exp -MethodName GetOwner -ErrorAction SilentlyContinue; if ($o -and $o.User) { $u = if ($o.Domain) { $o.Domain + ''\'' + $o.User } else { $o.User } } } ' +
    '}; ' +
    'if ([string]::IsNullOrWhiteSpace($u)) { exit 2 }; ' +
    '$tn = ''LockSuiteUiRelaunch_'' + [Guid]::NewGuid().ToString(''N'').Substring(0, 8); ' +
    '$tr = $q + $ui + $q; ' +
    '& schtasks.exe /Create /TN $tn /TR $tr /SC ONCE /ST 00:00 /RU $u /IT /RL LIMITED /F | Out-Null; ' +
    '$cRc = $LASTEXITCODE; ' +
    'if ($cRc -ne 0) { exit $cRc }; ' +
    '& schtasks.exe /Run /TN $tn | Out-Null; ' +
    '$rRc = $LASTEXITCODE; ' +
    'Start-Sleep -Milliseconds 500; ' +
    '& schtasks.exe /Delete /TN $tn /F | Out-Null; ' +
    'exit $rRc';

  Exec(psExe, '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command "' + psCmd + '"', '', SW_HIDE, ewWaitUntilTerminated, rc);
  AppendInstallLog('RelaunchUiForActiveUser (' + UiExePath + '): rc=' + IntToStr(rc));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  svc, uiExe, scExe, tmp, action, extra, installLogHint: String;
  rc, rc2, retry, hours, minutes: Integer;
  ok, ok2, installOk, startOk: Boolean;
begin
  if CurStep = ssPostInstall then
  begin
    svc := ExpandConstant('{app}\service\{#MyServiceExeName}');
    uiExe := ExpandConstant('{app}\ui\{#MyAppExeName}');
    scExe := ExpandConstant('{sys}\sc.exe');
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

    { 3) Registrar e iniciar el servicio de filtrado (--install es idempotente en upgrades y
         reaplica SCM failure recovery). }
    ok := Exec(svc, '--install', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendInstallLog('--install: exec=' + IntToStr(Ord(ok)) + ' rc=' + IntToStr(rc));
    installOk := ok and (rc = 0);
    if not installOk then
    begin
      AppendInstallLog('ERROR CRITICO: --install fallo (exec=' + IntToStr(Ord(ok)) + ', rc=' + IntToStr(rc) + ').');
      if ServiceExistedBefore then
      begin
        RestoreServiceFailureRecovery();
        Exec(scExe, 'start LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc2);
        AppendInstallLog('Fallback sc start tras fallo de --install: rc=' + IntToStr(rc2));
      end;
      if not WizardSilent then
        MsgBox('No se pudo registrar el servicio LockSuiteService (exec=' + IntToStr(Ord(ok)) + ', codigo=' + IntToStr(rc) + ').' + #13#10#13#10 +
               'Revise ' + installLogHint + ' y ejecute el instalador como Administrador.', mbCriticalError, MB_OK);
      Abort;
    end;

    ok := Exec(svc, '--start', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendInstallLog('--start: exec=' + IntToStr(Ord(ok)) + ' rc=' + IntToStr(rc));
    { 1056 = ERROR_SERVICE_ALREADY_RUNNING }
    startOk := ok and ((rc = 0) or (rc = 1056));
    if not startOk then
    begin
      AppendInstallLog('ADVERTENCIA: --start fallo (exec=' + IntToStr(Ord(ok)) + ', rc=' + IntToStr(rc) + '). Reaplicando failure recovery e intentando sc start...');
      LogServiceQueryState('Estado SCM tras fallo --start');
      RestoreServiceFailureRecovery();
      for retry := 1 to 2 do
      begin
        Sleep(1500);
        ok2 := Exec(scExe, 'start LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc2);
        AppendInstallLog('sc start respaldo intento ' + IntToStr(retry) + ': exec=' + IntToStr(Ord(ok2)) + ', rc=' + IntToStr(rc2));
        if ok2 and ((rc2 = 0) or (rc2 = 1056)) and WaitServiceRunning(15) then
        begin
          AppendInstallLog('sc start de respaldo tuvo exito en intento ' + IntToStr(retry) + ' (RUNNING confirmado).');
          startOk := True;
          Break;
        end;
      end;
      if not startOk then
      begin
        AppendInstallLog('ERROR CRITICO: sc start de respaldo tambien fallo (rc=' + IntToStr(rc2) + ').');
        LogServiceQueryState('Estado SCM final tras fallo sc start');
      end;
    end;

    if not startOk then
    begin
      if not WizardSilent then
        MsgBox('El servicio se registro, pero no pudo iniciarse (exec=' + IntToStr(Ord(ok)) + ', codigo=' + IntToStr(rc) + ').' + #13#10#13#10 +
               'Revise ' + installLogHint + ' o el Visor de Eventos de Windows.', mbCriticalError, MB_OK);
      Abort;
    end;

    { 4) En actualizaciones silenciosas, relanzar LockSuite.UI.exe en la sesion del usuario
         solo si estaba abierta en PrepareToInstall (si ya se cerro con auto-relaunch, UiWasRunning=False). }
    if WizardSilent and UiWasRunning then
    begin
      RelaunchUiForActiveUser(uiExe);
    end;
  end;
end;

function WaitServiceStopped(TimeoutSec: Integer): Boolean;
var
  cmdExe, scExe, outFile, upperOut: String;
  i, maxIter, rc: Integer;
  rawOut: AnsiString;
begin
  Result := False;
  cmdExe := ExpandConstant('{sys}\cmd.exe');
  scExe := ExpandConstant('{sys}\sc.exe');
  outFile := ExpandConstant('{tmp}\ls_scq.txt');
  maxIter := TimeoutSec * 2;
  if maxIter < 1 then maxIter := 1;

  for i := 1 to maxIter do
  begin
    DeleteFile(outFile);
    Exec(cmdExe, '/c ""' + scExe + '" query LockSuiteService > "' + outFile + '" 2>&1"', '', SW_HIDE, ewWaitUntilTerminated, rc);
    if rc = 1060 then
    begin
      DeleteFile(outFile);
      Result := True;
      Exit;
    end;

    if LoadStringFromFile(outFile, rawOut) then
    begin
      upperOut := UpperCase(String(rawOut));
      if (Pos('STOPPED', upperOut) > 0) or (Pos('1060', upperOut) > 0) then
      begin
        DeleteFile(outFile);
        Result := True;
        Exit;
      end;
    end;
    Sleep(500);
  end;

  DeleteFile(outFile);
end;

function WaitServiceStoppedOnce(): Boolean;
begin
  { Espera hasta 35 s (70 x 500 ms) cubriendo PowerShellTimeoutMs + Rollback de WFP. }
  Result := WaitServiceStopped(35);
end;

{ En una actualizacion, reparar ACLs previas (por si venian rotas de v0.6.0-0.6.4), detener
  el servicio y cerrar la GUI ANTES de copiar archivos, para poder sobrescribir los binarios.
  En una instalacion limpia estos comandos son inofensivos. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  scExe, taskkillExe, svcPath: String;
  i, rc: Integer;
  stopped, exited, unlocked: Boolean;
begin
  Result := '';
  NeedsRestart := False;
  scExe := ExpandConstant('{sys}\sc.exe');
  taskkillExe := ExpandConstant('{sys}\taskkill.exe');
  svcPath := ExpandConstant('{app}\service\{#MyServiceExeName}');

  ServiceExistedBefore := IsServiceInstalled();
  UiWasRunning := IsProcessRunning('LockSuite.UI.exe');
  AppendInstallLog('--- Inicio PrepareToInstall v{#MyAppVersion} (Silent=' + IntToStr(Ord(WizardSilent)) +
    ', ServiceExisted=' + IntToStr(Ord(ServiceExistedBefore)) +
    ', UiWasRunning=' + IntToStr(Ord(UiWasRunning)) + ') ---');

  RepairExistingAcls();

  if ServiceExistedBefore then
  begin
    { Desactivar temporalmente SCM failure recovery para que SCM no reinicie el binario viejo en medio del upgrade. }
    Exec(scExe, 'failure LockSuiteService reset= 0 actions= ""', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendInstallLog('sc failure reset: rc=' + IntToStr(rc));
    Exec(scExe, 'failureflag LockSuiteService 0', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendInstallLog('sc failureflag 0: rc=' + IntToStr(rc));

    Exec(scExe, 'stop LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc);
    AppendInstallLog('sc stop LockSuiteService: rc=' + IntToStr(rc));
    for i := 1 to 5 do
    begin
      if rc <> 1061 then Break;
      AppendInstallLog('sc stop devolvio 1061 (servicio aun no acepta controles); reintentando (' + IntToStr(i) + '/5)...');
      Sleep(1000);
      Exec(scExe, 'stop LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc);
      AppendInstallLog('sc stop LockSuiteService reintento ' + IntToStr(i) + ': rc=' + IntToStr(rc));
    end;

    stopped := WaitServiceStopped(35);
    AppendInstallLog('WaitServiceStopped (35s): stopped=' + IntToStr(Ord(stopped)));

    if not stopped then
    begin
      Exec(taskkillExe, '/F /IM LockSuite.Service.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
      exited := WaitProcessExited('LockSuite.Service.exe', 10000);
      stopped := WaitServiceStopped(10);
      AppendInstallLog('taskkill /F LockSuite.Service.exe: rc=' + IntToStr(rc) + ' exited=' + IntToStr(Ord(exited)) + ' scStopped=' + IntToStr(Ord(stopped)));

      if FileExists(svcPath) then
      begin
        Exec(svcPath, '--reset-wfp', '', SW_HIDE, ewWaitUntilTerminated, rc);
        AppendInstallLog('LockSuite.Service.exe --reset-wfp tras timeout: rc=' + IntToStr(rc));
      end;
    end
    else
    begin
      exited := WaitProcessExited('LockSuite.Service.exe', 8000);
      AppendInstallLog('WaitProcessExited post-stop: exited=' + IntToStr(Ord(exited)));
      if not exited then
      begin
        { Aunque SCM informo STOPPED, el proceso .NET puede seguir descargando handles del EXE;
          terminarlo evita que restartreplace deje la version vieja y pida reiniciar Windows. }
        Exec(taskkillExe, '/F /IM LockSuite.Service.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
        exited := WaitProcessExited('LockSuite.Service.exe', 10000);
        stopped := WaitServiceStopped(10);
        AppendInstallLog('taskkill /F LockSuite.Service.exe (post-STOPPED lingering): rc=' + IntToStr(rc) + ' exited=' + IntToStr(Ord(exited)) + ' scStopped=' + IntToStr(Ord(stopped)));

        if FileExists(svcPath) then
        begin
          Exec(svcPath, '--reset-wfp', '', SW_HIDE, ewWaitUntilTerminated, rc);
          AppendInstallLog('LockSuite.Service.exe --reset-wfp tras lingering: rc=' + IntToStr(rc));
        end;
      end;
    end;
    Sleep(300);
  end;

  StopUiProcesses();

  unlocked := WaitFileUnlocked(svcPath, 'LockSuite.Service.exe', 10000);
  if not unlocked then AppendInstallLog('ADVERTENCIA: LockSuite.Service.exe sigue bloqueado antes de [Files].');
  unlocked := WaitFileUnlocked(ExpandConstant('{app}\service\LockSuite.Service.dll'), 'LockSuite.Service.exe', 10000);
  if not unlocked then AppendInstallLog('ADVERTENCIA: LockSuite.Service.dll sigue bloqueado antes de [Files].');
  unlocked := WaitFileUnlocked(ExpandConstant('{app}\service\LockSuite.Core.dll'), 'LockSuite.Service.exe', 10000);
  if not unlocked then AppendInstallLog('ADVERTENCIA: LockSuite.Core.dll sigue bloqueado antes de [Files].');
  unlocked := WaitFileUnlocked(ExpandConstant('{app}\service\coreclr.dll'), 'LockSuite.Service.exe', 10000);
  if not unlocked then AppendInstallLog('ADVERTENCIA: coreclr.dll sigue bloqueado antes de [Files].');
  unlocked := WaitFileUnlocked(ExpandConstant('{app}\ui\{#MyAppExeName}'), 'LockSuite.UI.exe', 10000);
  if not unlocked then AppendInstallLog('ADVERTENCIA: LockSuite.UI.exe sigue bloqueado antes de [Files].');
  unlocked := WaitFileUnlocked(ExpandConstant('{app}\ui\LockSuite.UI.dll'), 'LockSuite.UI.exe', 10000);
  if not unlocked then AppendInstallLog('ADVERTENCIA: LockSuite.UI.dll sigue bloqueado antes de [Files].');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  scExe, psExe: String;
  rc: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    AppendInstallLog('--- Inicio usUninstall ---');
    StopUiProcesses();
    RepairExistingAcls();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    { Limpieza de respaldo solo si el servicio sigue presente (p. ej. si --uninstall no pudo correr). }
    if IsServiceInstalled() then
    begin
      scExe := ExpandConstant('{sys}\sc.exe');
      psExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
      Exec(scExe, 'stop LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc);
      WaitServiceStoppedOnce();
      Exec(scExe, 'delete LockSuiteService', '', SW_HIDE, ewWaitUntilTerminated, rc);
      Exec(psExe, '-NoProfile -WindowStyle Hidden -Command "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq ''LockSuiteDNS'' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"', '', SW_HIDE, ewWaitUntilTerminated, rc);
      AppendInstallLog('usPostUninstall fallback ejecutado (el servicio aun existia).');
    end;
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
    if not WizardSilent then
      MsgBox('LockSuite requiere Windows 10 o Windows 11 para operar con Windows Filtering Platform.', mbCriticalError, MB_OK);
    Result := False;
    Exit;
  end;
  Result := True;
end;
