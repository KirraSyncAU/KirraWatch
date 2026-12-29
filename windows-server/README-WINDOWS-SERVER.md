# KirraWatch for Windows — native GUI installer (sample)

For Windows users with **no Docker and no Linux experience**. KirraWatch
runs as a native Windows service — **no Docker, no WSL needed** (WSL is an
optional advanced route at the bottom, not the default).

![Sample screenshot: KirraWatch Windows setup wizard — checks, folders, admin, firewall LAN tickboxes, install + health](../docs/screenshots/19-windows-server-installer.png)

## Install (end user)

1. Run `KirraWatchServer-Setup-0.5.3.exe` (or the `.msi`) as administrator.
   Unsigned sample build: SmartScreen may warn "Windows protected your PC"
   → **More info → Run anyway**, only for a build you made/trust.
2. Setup wizard guides you:
   1. **Checking this PC** — Windows, RAM, free disk, ports
      8767/9443/5514/2055/6343/1162, OpenSSL for HTTPS.
   2. **Folders** — program `C:\Program Files\KirraWatch`, data
      `C:\ProgramData\KirraWatch` (config, database, certificates).
   3. **Admin login** — username + password (stored hashed, never plain).
   4. **Firewall (LAN only)** — tick portal/HTTPS/syslog/flow/sFlow/SNMP.
      Rules allow your local network only. **Never port-forward.**
      Optional: enrol this PC as a KirraWatch Agent (its OS Logs + health).
   5. **Install** — registers service `KirraWatchServer` (auto-start,
      restart on failure), starts it, checks the portal answers, opens it.
3. Finish in the portal: Settings → Security — trust the KirraWatch CA,
   enable **TOTP 2FA / passkey**. Point your firewall/router syslog at
   this PC's LAN IP, port **5514**; flow → **2055**.
4. **Tray icon** (near the clock): Open KirraWatch · Status · Restart
   service · Logs · Update · Backup now. Service keeps running if you
   exit the tray or log off.

No OpenSSL on the PC? Portal starts on HTTP (LAN only) and the wizard
tells you: `winget install ShiningLight.OpenSSL.Light`, set
`tls.enabled=true` in `C:\ProgramData\KirraWatch\config.json`, restart
the service → HTTPS on 9443.

## Upgrade / uninstall

- **Upgrade:** run the newer Setup/MSI. Data folder is preserved —
  admin, agents, cases, logs, certificates all stay.
- **Uninstall:** Settings → Apps → KirraWatch Server → Uninstall.
  It stops/removes the service and firewall rules, then asks:
  **Yes** = delete data too (complete removal), **No** = keep data for
  clean reinstall. Silent MSI complete removal:
  `msiexec /x KirraWatchServer-0.5.3.msi /qn KIRRA_DELETE_DATA=1`
  Silent EXE: `KirraWatchServer-Setup-0.5.3.exe /VERYSILENT`
  (add `/DELETEDATA=1` on uninstall to also delete data).

## Build on your Windows desktop (Rasel)

From the full repo (needs `..\app.py`), open `windows-server`, then
double-click **`Build-KirraWatchServer.cmd`** or:

```powershell
cd windows-server
.\Build-KirraWatchServer.cmd
```

Checks/installs via winget if missing: Python 3.12, Inno Setup 6,
.NET SDK 8, **WiX 5.0.2 pinned** (WiX 7 avoided — fee EULA). Builds and
verifies both, printing path, size and SHA256:

- `Output\KirraWatchServer-Setup-0.5.3.exe`
- `Output\KirraWatchServer-0.5.3.msi`

No token/password in any build script. Test on a test PC/VM first:
install → wizard → portal answers → service running → tray menu →
syslog test event → upgrade keeps data → uninstall Yes/No data choice.
Report any error text exactly as shown.

## Optional advanced: WSL route (not default)

Only if you specifically want Linux inside Windows. Native is smoother
for a log receiver (WSL2 UDP forwarding is unreliable).

1. PowerShell (admin): `wsl --status`; if missing `wsl --install -d Debian`,
   then **reboot** when Windows asks.
2. Open Debian once, create the Linux user, then:
   `curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraWatch/main/install.sh | sudo bash`
3. LAN access: Windows Firewall LocalSubnet rules + `netsh interface
   portproxy` for 8767/9443 TCP. Keep the PC awake or logs will gap.
4. Autostart: Task Scheduler at logon →
   `wsl -d Debian -u root -- systemctl start kirrawatch`.
   Guided plan anytime: `KirraWatchServer.exe --wsl-plan`.

Concept, idea and project management — Rasel Mahmud · Kirra Sync AU ·
MIT © Rasel Mahmud. LAN only — never port-forward receiver ports.
