; KirraWatch Agent - Inno Setup script (Setup EXE installer)
; Build on Windows: Build-All.cmd (auto-installs Python/Inno/WiX/
; PyInstaller via winget/pip, builds KirraWatchAgent.exe first).
; User download is this Setup EXE (plus MSI, Portable ZIP and
; KirraWatchAgent-Portable.exe) - never a build kit.
; Installs agent EXE + tray icon; heartbeat runs as scheduled task
; "KirraWatch Agent" at logon; tray double-click opens local portal
; http://127.0.0.1:8782/ (no login). Config/token in
; %ProgramData%\KirraWatchAgent\kirrawatch-agent.json, kept on upgrade.
#define MyAppName "KirraWatch Agent"
#define MyAppVersion "0.6.1"
#define MyAppPublisher "KirraSyncAU"

[Setup]
AppId={{64545B4A-FCD8-429A-AB68-CF85AE8C0B19}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://github.com/KirraSyncAU/KirraWatch
DefaultDirName={autopf}\KirraWatchAgent
DefaultGroupName=KirraWatch Agent
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\downloads
OutputBaseFilename=KirraWatchAgent-Setup-{#MyAppVersion}
SetupIconFile=kirrawatch.ico
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\kirrawatch.ico

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\..\build-agent\KirraWatchAgent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "KirraWatchAgentTray.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "kirrawatch.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "kirrawatch.png"; DestDir: "{app}"; Flags: ignoreversion
Source: "portable\README.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\VERSION"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\KirraWatchAgent"; Permissions: users-modify

[Icons]
Name: "{group}\KirraWatch Agent"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"" -InstallDir ""{app}"" -Open"; IconFilename: "{app}\kirrawatch.ico"
Name: "{group}\Open KirraWatch Agent portal"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"" -InstallDir ""{app}"" -Open"; IconFilename: "{app}\kirrawatch.ico"
Name: "{group}\Uninstall KirraWatch Agent"; Filename: "{uninstallexe}"
Name: "{commonstartup}\KirraWatch Agent Tray"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"" -InstallDir ""{app}"""; IconFilename: "{app}\kirrawatch.ico"

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "KirraWatchAgentTray"; ValueData: "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"" -InstallDir ""{app}"""; Flags: uninsdeletevalue

[Run]
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /TN ""KirraWatch Agent"" /TR ""\""{app}\KirraWatchAgent.exe\"" --loop"" /SC ONLOGON /RL HIGHEST /F"; Flags: runhidden waituntilterminated
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\KirraWatchAgentTray.ps1"" -InstallDir ""{app}"" -Open"; Description: "Open KirraWatch Agent portal in browser"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""KirraWatch Agent"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteAgentTask"

[UninstallDelete]
Type: files; Name: "{commonappdata}\KirraWatchAgent\kirrawatch-agent.json"; Check: DeleteData
Type: files; Name: "{commonappdata}\KirraWatchAgent\kirrawatch-agent-state.json"; Check: DeleteData
Type: files; Name: "{commonappdata}\KirraWatchAgent\kirrawatch-agent-tray.log"; Check: DeleteData
Type: files; Name: "{commonappdata}\KirraWatchAgent\kirrawatch-agent-portal-journal.jsonl"; Check: DeleteData
Type: files; Name: "{commonappdata}\KirraWatchAgent\kirrawatch-agent-paused.json"; Check: DeleteData

[Code]
// Upgrade fix: an old tray process keeps its old menu in memory and the
// single-instance mutex blocks the new tray, so kill old tray + agent
// before files are replaced; [Run] postinstall restarts the new tray.
procedure CurStepChanged(CurStep: TSetupStep);
var ResultCode: Integer;
begin
  if CurStep = ssInstall then begin
    Exec('powershell.exe', '-NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like ''*KirraWatchAgentTray.ps1*'' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('schtasks.exe', '/End /TN "KirraWatch Agent"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('taskkill.exe', '/IM KirraWatchAgent.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;
var DeleteDataAsked: Boolean; DeleteDataAnswer: Boolean;
function DeleteData: Boolean;
begin
  if not IsUninstaller then Result := False
  else if DeleteDataAsked then Result := DeleteDataAnswer
  else begin
    DeleteDataAsked := True;
    DeleteDataAnswer := MsgBox('Delete KirraWatch Agent settings/data as well (server + token config)?' + #13#10 +
      'Yes = complete removal. No = keep settings for reinstall/upgrade.',
      mbConfirmation, MB_YESNO) = IDYES;
    Result := DeleteDataAnswer;
  end;
end;
