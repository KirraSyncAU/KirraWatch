# KirraWatch Agent — Windows BuildKit (0.6.2)

Concept, idea and project management: Rasel Mahmud (founder).
Developers: Ashi and Arizrah. MIT. Copyright contact:
KirraSyncAU@gmail.com. GitHub: https://github.com/KirraSyncAU/KirraWatch

## Build (Windows desktop)

Unzip `KirraWatchAgent-Windows-BuildKit-0.6.2.zip`, open the
`KirraWatchAgent-0.6.2` folder and double-click **`Build-All.cmd`**
(at the top of the kit; it runs `agent\windows-installer\Build-All.cmd`).

- Auto-elevates (Administrator prompt once).
- Auto-installs every missing build tool — winget/App Installer,
  Python 3.12, Inno Setup, .NET SDK + WiX, Git, VC++ runtime,
  PyInstaller — no manual step. Progress + log:
  `downloads\build.log`. Fails loud with the log tail, never blank.
- Outputs in `downloads\`:
  - `KirraWatchAgent-Setup-0.6.2.exe` — Setup EXE installer
  - `KirraWatchAgent-0.6.2.msi` — MSI installer
  - `KirraWatchAgent-Portable-0.6.2.zip` — portable ZIP (unzip,
    `Start-KirraWatchAgent.cmd`, tray + portal, no install/login)
  - `KirraWatchAgent-Portable.exe` — portable onefile EXE
    (double-click, UAC once, tray + browser, NO login)
  - `SHA256SUMS-0.6.2.txt`

User downloads are Setup EXE / MSI / Portable only — never the BuildKit.

## Installed agent

- Installs to `Program Files\KirraWatchAgent` (agent EXE + tray).
- Heartbeat runs as scheduled task **KirraWatch Agent** at logon.
- Tray icon autostarts; double-click opens the local portal
  http://127.0.0.1:8782/ (no login, this PC only). Right-click:
  Status, **Open Watch Agent portal (this PC - 127.0.0.1:8782)**,
  **Open KirraWatch server portal** (shows your configured server
  address), Post-Install / Patch, Pause/Resume
  logs, Apps inventory, Update check, Restart agent, Logs, About,
  Copy system info, Exit tray.
- Config/token: `%ProgramData%\KirraWatchAgent\kirrawatch-agent.json`
  (generate the token in the KirraWatch server portal →
  Integrations; never share it). Kept on upgrade; uninstall asks
  keep/delete data.

## Files

| File | Purpose |
|---|---|
| `Build-All.cmd` | Full build: deps → agent EXE → Setup/MSI/portable |
| `Build-PortableExe.ps1/.cmd` | PyInstaller agent + portable EXE only |
| `Build-Portable.ps1` | Portable ZIP staging + audit |
| `KirraWatchAgent.spec` | Installed `KirraWatchAgent.exe` (asInvoker) |
| `KirraWatchAgent-Portable.spec` + `.manifest` | Portable EXE (requireAdministrator) |
| `KirraWatchAgent.iss` | Inno Setup EXE |
| `KirraWatchAgent.wxs` | WiX MSI (one file/component, explicit GUIDs) |
| `KirraWatchAgentTray.ps1` | Tray icon (`-Open` opens portal, health-wait) |
| `portable/` | Start script, README, portable.flag |
