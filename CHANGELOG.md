# Changelog

## 2026-12-28 — Windows GUI installer sample (native service, no Docker/WSL)
- `windows-server/`: GUI wizard (checks Windows/RAM/disk/ports, folders,
  admin hashed, firewall LAN tickboxes 8767/9443/5514/2055/6343/1162,
  service KirraWatchServer auto-start + health, open portal, optional
  agent enrol this PC), tray app (Open/Status/Restart/Logs/Update/Backup),
  Inno EXE + WiX MSI + one-command desktop build kit (WiX 5.0.2 pinned,
  SHA256), upgrade preserves ProgramData, uninstall optional data delete,
  SmartScreen unsigned note. WSL optional advanced guided plan only.
- Sample/mock tested here (checks/plan/config/backup/firewall/service
  commands); no real Windows install yet — Rasel builds EXE/MSI on desktop
  and tests on a test PC/VM before any release claim. Screenshot 19,
  Help topic, guides, demo, description/Features/About updated per
  docs/UPDATE-SOP.md. Deploy state: built/pushed, not live.

## 2026-12-28 — ISO sample scaffold + shell branding (no ISO yet)
- Debian live-build scaffold same base as KirraNAS: KirraWatch default
  main, optional Wazuh/KirraNAS/Backup/Gate/NVR user choice, first-boot
  portal IP/admin/TOTP/passkey/syslog/flow/agent enrol, amd64 first,
  i386 feasibility, SHA256 + VM test script. Blocker: no live-build/QEMU
  on build host and current KirraNAS base with Arizrah — no ISO claimed.
- Shell branding KirraNAS style: logo/banner/name/version/hostname/
  portal IP in MOTD, issue, profile.d and first-boot tty. Screenshot 18.

## 2026-12-28 — OS Logs + ticketing (built/pushed, not live yet)
- OS Logs menu (nav + floating dock): Windows/Linux/macOS live agent
  capture with bookmark dedupe/offline queue/privacy scrub; Android/iOS
  import + health only (sandbox limit stated). Plain-English Event
  ID/subsystem explanations, Investigate/Create Case, weekly OS summary.
- Ticketing settings: job complete / case created/closed / critical /
  weekly OS logs to user's own ticketing email (Notifications SMTP) and/or
  webhook, templates, PDF/CSV attach, schedule, test, queue/retry,
  Agent Actions log.
- Agent 0.3.0 (`--os-logs-once`, `--os-logs-plan`). Screenshot 17, Help,
  guides, demo and description/Features/About copy updated per
  docs/UPDATE-SOP.md. Deploy pending owner desktop step.

## 2026-12-28 — Universal log ingestion (built/pushed, not live yet)
- Any firewall/router/server log: syslog/CEF/LEEF/JSON/XML/CSV, flow,
  sFlow, SNMP traps, API/file import; unknown raw kept searchable.

## 2026-12-28 — Notifications standard (built/pushed, not live yet)
- Email SMTP wizard, Telegram, generic webhook, weekly report PDF,
  queue/retry, encrypted secrets, Agent Actions log.
