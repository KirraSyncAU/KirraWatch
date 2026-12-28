# KirraWatch BuildKit 0.5.0 — standalone Windows build

Concept, idea and project management — Rasel Mahmud. MIT.

This kit is **standalone**: `app.py` + `assets/` sit at the kit root beside
`agent\` and `windows-server\`, so the server build finds `..\app.py`.
Do not move folders out of the kit before building.

## Build everything (one double-click)

1. Unzip the whole kit, e.g. to `C:\KirraWatch-BuildKit-0.5.0\`.
2. Double-click **`Build-All.cmd`** (normal window, not admin).
   Security warning → **Run** (unsigned script you downloaded from your share).
3. Missing dependencies install automatically via **winget**:
   Python 3.12, Inno Setup 6, .NET SDK 8, WiX 5.0.2 pinned
   (WiX 7 is not used — fee EULA). First run can take a few minutes.
4. Outputs (verified by the scripts, size + SHA256 printed):
   - `agent\windows-installer\Output\KirraWatchAgent-Setup-0.5.0.exe`
   - `agent\windows-installer\Output\KirraWatchAgent-0.5.0.msi`
   - `windows-server\Output\KirraWatchServer-Setup-0.5.0.exe`
   - `windows-server\Output\KirraWatchServer-0.5.0.msi`

Build one side only: `agent\windows-installer\Build-KirraWatchAgent.cmd`
or `windows-server\Build-KirraWatchServer.cmd`.

## Test install

- Agent: run Setup/MSI as admin on the test PC; upgrade keeps config/token;
  tray icon appears at logon. Uninstall asks about deleting data.
- Server: run Setup/MSI as admin on a test PC/VM; wizard sets admin,
  firewall (LAN only), service + tray, opens portal.
- SmartScreen warns because builds are unsigned: **More info → Run anyway**,
  only for a build you just made from this kit.

No token or password is in this kit — never add one. LAN-only, no port forwarding.
