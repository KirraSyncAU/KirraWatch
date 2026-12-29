; KirraWatch Server for Windows — Inno Setup EXE installer (native, no Docker/WSL)
; Build: ISCC.exe KirraWatchServer.iss  (after PyInstaller, dist\KirraWatchServer.exe)
; Silent: KirraWatchServer-Setup-0.5.3.exe /VERYSILENT
; Upgrade keeps C:\ProgramData\KirraWatch (config/db/tls). Uninstall asks
; delete-data; silent keeps data unless /DELETEDATA=1.
#define MyAppName "KirraWatch Server"
#define MyAppVersion "0.5.3"
#define MyAppPublisher "KirraSync AU"

[Setup]
AppId={{8F3A2C41-6B7D-4E9A-A1C2-KIRRAWATCH02}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://kirrasync.au
DefaultDirName={autopf}\KirraWatch
DefaultGroupName=KirraWatch
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=KirraWatchServer-Setup-{#MyAppVersion}
SetupIconFile=assets\kirrawatch.ico
WizardImageFile=assets\wizard.bmp
WizardSmallImageFile=assets\banner.bmp
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\KirraWatchServer.exe
; Unsigned sample: SmartScreen warns — More info > Run anyway (trusted build only).
; Code signing: uncomment + set SignTool in Inno IDE / ISCC /S"signtool=..."
; SignTool=signtool

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Dirs]
Name: "{commonappdata}\KirraWatch"; Permissions: users-modify
Name: "{commonappdata}\KirraWatch\backups"

[Files]
Source: "dist\KirraWatchServer.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "KirraWatchTray.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\kirrawatch.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "README-WINDOWS-SERVER.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\KirraWatch Setup Wizard"; Filename: "{app}\KirraWatchServer.exe"; Parameters: "--wizard"
Name: "{group}\Open KirraWatch Portal"; Filename: "http://127.0.0.1:8767/"
Name: "{group}\KirraWatch Tray"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchTray.ps1"""; IconFilename: "{app}\kirrawatch.ico"
Name: "{commonstartup}\KirraWatch Tray"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchTray.ps1"""; IconFilename: "{app}\kirrawatch.ico"
Name: "{group}\Uninstall KirraWatch Server"; Filename: "{uninstallexe}"

[Registry]
; Tray auto-start at logon (ALL users). HKCU was wrong: admin installer
; wrote admin hive, logged-in user never got tray (same bug as agent).
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "KirraWatchTray"; ValueData: "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchTray.ps1"""; Flags: uninsdeletevalue

[Run]
; GUI wizard: checks, folders, admin, firewall LAN tickboxes, service, health.
Filename: "{app}\KirraWatchServer.exe"; Parameters: "--wizard"; Description: "Run KirraWatch setup wizard (checks, admin, firewall, service)"; Flags: postinstall nowait skipifsilent
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchTray.ps1"""; Description: "Start KirraWatch tray icon"; Flags: postinstall nowait skipifsilent runasoriginaluser
; Silent install: apply default plan (all LAN ports, existing config kept).
Filename: "{app}\KirraWatchServer.exe"; Parameters: "--install"; Flags: runhidden waituntilterminated; Check: WizardSilent

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop KirraWatchServer"; Flags: runhidden; RunOnceId: "StopSvc"
Filename: "sc.exe"; Parameters: "delete KirraWatchServer"; Flags: runhidden; RunOnceId: "DeleteSvc"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""KirraWatch portal 8767/TCP (LAN only)"""; Flags: runhidden; RunOnceId: "Fw1"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""KirraWatch https 9443/TCP (LAN only)"""; Flags: runhidden; RunOnceId: "Fw2"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""KirraWatch syslog 5514/UDP (LAN only)"""; Flags: runhidden; RunOnceId: "Fw3"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""KirraWatch syslog 5514/TCP (LAN only)"""; Flags: runhidden; RunOnceId: "Fw4"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""KirraWatch netflow 2055/UDP (LAN only)"""; Flags: runhidden; RunOnceId: "Fw5"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""KirraWatch sflow 6343/UDP (LAN only)"""; Flags: runhidden; RunOnceId: "Fw6"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""KirraWatch snmp 1162/UDP (LAN only)"""; Flags: runhidden; RunOnceId: "Fw7"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\KirraWatch"; Check: DeleteData

[Code]
function ParamValue(Name: String): String;
var I: Integer; P: String;
begin
  Result := '';
  for I := 1 to ParamCount do begin
    P := ParamStr(I);
    if Pos('/' + Name + '=', UpperCase(P)) = 1 then
      Result := Copy(P, Length(Name) + 3, MaxInt);
  end;
end;
var DeleteDataAsked: Boolean; DeleteDataAnswer: Boolean;
function DeleteData: Boolean;
begin
  { [UninstallDelete] Check is also evaluated during Setup, where
    UninstallSilent raises "Cannot call UninstallSilent during Setup".
    Guard with IsUninstaller; during Setup/upgrade always keep data. }
  if not IsUninstaller then Result := False
  else if DeleteDataAsked then Result := DeleteDataAnswer
  else begin
    DeleteDataAsked := True;
    if ParamValue('DELETEDATA') = '1' then DeleteDataAnswer := True
    else if UninstallSilent then DeleteDataAnswer := False
    else DeleteDataAnswer := MsgBox('Delete KirraWatch Server settings/data as well?' + #13#10 +
      'Yes = complete removal. No = keep settings for a clean reinstall/upgrade.',
      mbConfirmation, MB_YESNO) = IDYES;
    Result := DeleteDataAnswer;
  end;
end;
function PrepareToInstall(var NeedsRestart: Boolean): String;
var ResultCode: Integer;
begin
  { Upgrade in place: stop running server so files can be replaced.
    Config/token/data are untouched and preserved. }
  Exec('sc.exe', 'stop KirraWatchServer', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  { Kill old tray too: it holds the single-instance mutex, otherwise the
    new post-install tray exits and no icon shows after upgrade. }
  Exec('powershell.exe', '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -Filter \"Name=''powershell.exe''\" | Where-Object { $_.CommandLine -like ''*KirraWatchTray.ps1*'' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM KirraWatchServer.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
