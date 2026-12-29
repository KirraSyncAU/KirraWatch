# KirraWatch BuildKit 0.5.3 — standalone Windows build

Concept, idea and project management — Rasel Mahmud. MIT.

This kit is **standalone**: `app.py` + `assets/` sit at the kit root beside
`agent\` and `windows-server\`, so the server build finds `..\app.py`.
Do not move folders out of the kit before building.

## Build everything (one double-click)

1. Unzip the whole kit, e.g. to `C:\KirraWatch-BuildKit-0.5.3\`.
2. Double-click **`Build-All.cmd`** (normal window, not admin).
   Security warning → **Run** (unsigned script you downloaded from your share).
3. Missing dependencies install automatically via **winget**:
   Python 3.12, Inno Setup 6, .NET SDK 8, WiX 5.0.2 pinned
   (WiX 7 is not used — fee EULA). First run can take a few minutes.
4. Outputs (verified by the scripts, size + SHA256 printed):
   - `agent\windows-installer\Output\KirraWatchAgent-Setup-0.5.3.exe`
   - `agent\windows-installer\Output\KirraWatchAgent-0.5.3.msi`
   - `windows-server\Output\KirraWatchServer-Setup-0.5.3.exe`
   - `windows-server\Output\KirraWatchServer-0.5.3.msi`

Build one side only: `agent\windows-installer\Build-KirraWatchAgent.cmd`
or `windows-server\Build-KirraWatchServer.cmd`.

## Test install

- Agent: run Setup/MSI as admin on the test PC; upgrade keeps config/token;
  tray icon appears at logon. Uninstall asks about deleting data.
- Server: run Setup/MSI as admin on a test PC/VM; wizard sets admin,
  firewall (LAN only), service + tray, opens portal.

## Tray test (0.5.3 fix - same pattern as KirraBackup tray)

1. Build, then install Agent Setup over the old one (keep both
   post-install ticks: configure + "Start KirraWatch Agent tray icon").
   A balloon "KirraWatch Agent - Tray icon running" should appear.
2. Click the **^ arrow** near the clock: KirraWatch Agent icon should be
   there (Windows 11 hides new icons in overflow) - drag it out to pin.
3. Right-click icon: Status / Open portal / Pause logs / Exit tray.
   Exit tray, then Start menu > KirraWatch > KirraWatch Agent Tray:
   icon comes back. Log off/on: icon returns by itself.
4. Same for Server Setup: "KirraWatch Tray" icon + balloon.
5. If still missing, check the log (new line each start, with script +
   icon path; "already running" = old tray still holding the mutex):
   - Agent: `C:\ProgramData\KirraWatchAgent\kirrawatch-agent-tray.log`
   - Server: `C:\ProgramData\KirraWatch\kirrawatch-tray.log`
   Send Ashi the last 5 lines - that says exactly where it stopped.
- SmartScreen warns because builds are unsigned: **More info → Run anyway**,
  only for a build you just made from this kit.

No token or password is in this kit — never add one. LAN-only, no port forwarding.
