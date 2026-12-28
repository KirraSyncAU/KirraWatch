# KirraWatch Agent — direct data to KirraWatch

Lightweight agent for **Windows / Linux / macOS**, Python 3 standard library
only. It sends evidence **directly** to KirraWatch (no Wazuh manager needed):

- Heartbeat + inventory: hostname, OS, user, IP, disk free
- Patch: pending updates (apt/dnf/softwareupdate; Windows last hotfix — honest
  unknown where elevation/API is needed)
- Antivirus + firewall status (Defender/UFW/firewalld/macOS firewall)
- Recent/failed logins (best effort; Windows Security log may need admin)
- FIM: SHA-256 of watched files, reports modified/deleted

Security: shared token in `X-KirraWatch-Token` header, TLS verified by
default. Use an `https://` KirraWatch URL (KirraNAS/TLS proxy) off-LAN;
`http://` warns and is trusted-LAN only. Config file holds the token —
keep it private (installers chmod 600 where supported).

## Quick test
```bash
python3 kirrawatch_agent.py --status
python3 kirrawatch_agent.py --server http://KIRRAWATCH-HOST:8767 --token TOKEN --once
python3 kirrawatch_agent.py --tray        # status GUI window
python3 kirrawatch_agent.py --install-plan
```
Generate the token in KirraWatch → Integrations → KirraWatch Agent.

## Sample installers (plan, not signed releases yet)
- Windows: `install-windows.ps1` — Program Files + Scheduled Task at logon
- Linux: `install-linux.sh` — systemd `kirrawatch-agent` service
- macOS: `install-macos.sh` — LaunchAgent

Roadmap: signed MSI/PKG/DEB, system-tray icon (pystray), auto-update,
per-agent tokens, Windows Update pending count via COM API.

## Patch executor (Phase 1 sample)
`patch_executor.py` is the privileged half, split from the low-privilege reporter: it accepts ONLY HMAC-signed, allowlisted jobs (`apt_security_update`, `apt_all_update`, separate `reboot_device` with no packages), with expiry, nonce replay guard and per-device revocable keys — no arbitrary shell/scripts from the portal, reboot never bundled with patching. Default `MockAptExecutor` patches/reboots nothing; the real `AptExecutor` refuses unless explicitly enabled on a named test device. Portal names every agent by device (`KirraWatch Agent — hostname (IP)`), auto-creates/links the patch case, auto-closes only after verified re-scan/health/no-reboot-waiting, and queues reboot confirmations in Action Needed. See `../docs/END-USER-GUIDE.md` and `../docs/TECH-SOP.md` (sample screenshots included).

## OS Logs (agent 0.3.0)
Windows/Linux/macOS live capture to `POST /api/agent/os-logs` with bookmark
dedupe, offline queue and privacy scrub. `python3 kirrawatch_agent.py
--os-logs-once` sends once; `--os-logs-plan` prints capability by OS.
Android/iOS: import + health only in the portal (sandbox limit).
Config: `os_logs_enabled`, `os_logs_max_events`, `os_logs_channels`.
