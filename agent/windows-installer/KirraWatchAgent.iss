; KirraWatch Agent - Inno Setup script (EXE installer)
; Build: ISCC.exe KirraWatchAgent.iss   (after PyInstaller, dist\*.exe)
; Silent: KirraWatchAgent-Setup-0.5.3.exe /VERYSILENT /SERVER=http://192.168.11.9:8767 /TOKEN=xxxx
#define MyAppName "KirraWatch Agent"
#define MyAppVersion "0.5.3"
#define MyAppPublisher "KirraSync AU"

[Setup]
AppId={{8F3A2C41-6B7D-4E9A-A1C2-KIRRAWATCH01}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://kirrasync.au
DefaultDirName={autopf}\KirraWatchAgent
DefaultGroupName=KirraWatch
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=KirraWatchAgent-Setup-{#MyAppVersion}
SetupIconFile=assets\kirrawatch.ico
WizardImageFile=assets\wizard.bmp
WizardSmallImageFile=assets\banner.bmp
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\KirraWatchAgent.exe
; Code signing: uncomment + set SignTool in Inno IDE / ISCC /S"signtool=..."
; SignTool=signtool

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "dist\KirraWatchAgent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\KirraWatchAgentSetup.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\kirrawatch.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "KirraWatchAgentTray.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
; Config/state/pause in ProgramData, writable by standard users
; (Program Files gave setup GUI "Permission denied" 28 Dec).
Name: "{commonappdata}\KirraWatchAgent"; Permissions: users-modify

[Icons]
Name: "{group}\KirraWatch Agent Setup"; Filename: "{app}\KirraWatchAgentSetup.exe"
Name: "{group}\KirraWatch Agent Status"; Filename: "{app}\KirraWatchAgent.exe"; Parameters: "--status"
Name: "{group}\KirraWatch Agent Tray"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"""; IconFilename: "{app}\kirrawatch.ico"
Name: "{group}\Uninstall KirraWatch Agent"; Filename: "{uninstallexe}"
; Visible autostart for every user at logon (plus HKLM Run below)
Name: "{commonstartup}\KirraWatch Agent Tray"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"""; IconFilename: "{app}\kirrawatch.ico"

[Registry]
; Tray auto-start at logon (all users, per-machine install); removed on uninstall.
; HKCU was wrong here: admin installer wrote the admin's hive, tray never showed.
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "KirraWatchAgentTray"; ValueData: "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"""; Flags: uninsdeletevalue

[Run]
; Configure from wizard page / silent params, register + start task
Filename: "{app}\KirraWatchAgentSetup.exe"; Parameters: "--server ""{code:GetServer}"" --token ""{code:GetToken}"""; Flags: runhidden waituntilterminated; Check: HasServerToken
; No params given: open GUI setup after install
Filename: "{app}\KirraWatchAgentSetup.exe"; Description: "Configure KirraWatch Agent (server + token)"; Flags: postinstall nowait skipifsilent; Check: NoServerToken
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"""; Description: "Start KirraWatch Agent tray icon"; Flags: postinstall nowait skipifsilent runasoriginaluser


[UninstallRun]
Filename: "schtasks.exe"; Parameters: "/End /TN ""KirraWatch Agent"""; Flags: runhidden; RunOnceId: "StopTask"
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""KirraWatch Agent"" /F"; Flags: runhidden; RunOnceId: "DeleteTask"
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""KirraWatch Patch Executor"" /F"; Flags: runhidden; RunOnceId: "DeleteExecutorTask"

; Config/token/state are NOT deleted automatically: uninstall asks
; (optional data delete). Silent uninstall keeps data unless /DELETEDATA.
[UninstallDelete]
Type: files; Name: "{commonappdata}\KirraWatchAgent\kirrawatch-agent-state.json"; Check: DeleteData
Type: files; Name: "{commonappdata}\KirraWatchAgent\kirrawatch-agent.json"; Check: DeleteData
Type: files; Name: "{commonappdata}\KirraWatchAgent\kirrawatch-agent-paused.json"; Check: DeleteData
Type: files; Name: "{app}\kirrawatch-agent-state.json"; Check: DeleteData
Type: files; Name: "{app}\kirrawatch-agent.json"; Check: DeleteData

[Code]
var ServerPage: TInputQueryWizardPage;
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
procedure InitializeWizard;
begin
  ServerPage := CreateInputQueryPage(wpSelectDir, 'KirraWatch connection',
    'Where should this agent send its data?',
    'Server address and agent token from KirraWatch portal -> Integrations -> KirraWatch Agent. Leave blank to configure later.');
  ServerPage.Add('KirraWatch server address:', False);
  ServerPage.Add('Agent token:', True);
  ServerPage.Values[0] := ParamValue('SERVER');
  if ServerPage.Values[0] = '' then ServerPage.Values[0] := 'http://192.168.11.9:8767';
  ServerPage.Values[1] := ParamValue('TOKEN');
end;
function GetServer(Param: String): String; begin Result := ServerPage.Values[0]; end;
function GetToken(Param: String): String; begin Result := ServerPage.Values[1]; end;
function HasServerToken: Boolean; begin Result := (GetServer('') <> '') and (GetToken('') <> ''); end;
function ConfigExists: Boolean;
begin
  Result := FileExists(ExpandConstant('{commonappdata}\KirraWatchAgent\kirrawatch-agent.json'))
         or FileExists(ExpandConstant('{app}\kirrawatch-agent.json'));
end;
procedure CurStepChanged(CurStep: TSetupStep);
begin
  { Migrate legacy Program Files config to ProgramData, keep token. }
  if CurStep = ssPostInstall then
    if (not FileExists(ExpandConstant('{commonappdata}\KirraWatchAgent\kirrawatch-agent.json')))
       and FileExists(ExpandConstant('{app}\kirrawatch-agent.json')) then
      FileCopy(ExpandConstant('{app}\kirrawatch-agent.json'),
               ExpandConstant('{commonappdata}\KirraWatchAgent\kirrawatch-agent.json'), False);
end;
{ Upgrade with existing config/token: do not re-open setup, keep settings. }
function NoServerToken: Boolean; begin Result := (not HasServerToken) and (not ConfigExists); end;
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
    else DeleteDataAnswer := MsgBox('Delete KirraWatch Agent settings/data as well?' + #13#10 +
      'Yes = complete removal. No = keep settings for a clean reinstall/upgrade.',
      mbConfirmation, MB_YESNO) = IDYES;
    Result := DeleteDataAnswer;
  end;
end;
function PrepareToInstall(var NeedsRestart: Boolean): String;
var ResultCode: Integer;
begin
  { Upgrade in place: stop running agent so files can be replaced.
    Config/token/data are untouched and preserved. }
  Exec('schtasks.exe', '/End /TN "KirraWatch Agent"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('powershell.exe', '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -Filter \"Name=''powershell.exe''\" | Where-Object { $_.CommandLine -like ''*KirraWatchAgentTray.ps1*'' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM KirraWatchAgent.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
