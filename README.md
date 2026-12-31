<p align="center"><img src="assets/icon.webp" width="96" alt="KirraWatch icon"></p>

# KirraWatch

![KirraWatch overview banner — Enterprise-grade SIEM / SOC, simplified: Investigate, Cases, Agent Actions, OS Logs, Apps cleanup, Log Forwarder, Auto-patch, Weekly report. LAN-only, self-hosted, no subscription](docs/banner-overview.png)


<!-- kirra-e8-security -->
## 🛡 Security first — Essential Eight aligned

![Security first](https://img.shields.io/badge/Security-first-6d28d9) ![Essential Eight aligned](https://img.shields.io/badge/Essential%20Eight-aligned-0f766e) ![Password recovery](https://img.shields.io/badge/Password-recovery%20added-16a34a) ![No backdoor](https://img.shields.io/badge/No-backdoor%20%2F%20no%20default%20password-b91c1c)

**KirraWatch is built security-first, following the Australian Cyber Security Centre (ACSC) Essential Eight.** Security is not an add-on: it is part of the KirraSyncAU Build SOP applied to every project — secure sign-in, least-privilege access, patching, backups, audit logging, and plain-English guidance for normal users. *(Essential Eight aligned/followed — this is a design and build standard, not a formal ACSC certification.)*

- **Secure sign-in by default** — password show/hide (👁) on every password field, live password-strength meter, confirm-password on setup/reset, and an Essential Eight recommendation card on the login and setup screens.
- **Password recovery added** — one-use recovery codes shown once at setup in an in-app modal (copy / download / print, with a “saved securely” tick before you continue), TOTP two-factor authentication with backup codes, KirraNAS SSO admin reset where connected, and local console/SSH or timed one-use USB/share reset-file recovery for the owner. **No backdoor and no default/master password.**
- **Account protection** — failed-login lockout, sessions cleared on reset, and every recovery attempt audit-logged in the Log Viewer / Agent Actions journal.
- **Essential Eight in practice** — application control and patching guidance, restricted admin privileges, multi-factor authentication, regular backups with restore testing, and hardening defaults are built into setup, Pre-Install/Post-Install and Help guidance across KirraSyncAU apps.

![KirraWatch secure sign-in — password eye, strength meter, Essential Eight card and password recovery](docs/screenshots/login-essential-eight.svg)

📖 Full guide: [docs/ACCOUNT-RECOVERY.md](docs/ACCOUNT-RECOVERY.md) — recovery codes, 2FA, SSO/console reset, and what to do if you are locked out.
<!-- /kirra-e8-security -->

## The idea

Logs are hard. A firewall, router or server can tell you exactly what
happened — but only in raw lines nobody has time to read, and every brand
speaks a different dialect. KirraWatch is one LAN-only receiver for **any**
firewall, router or server log, and it explains what it sees in **plain
English**: traffic-light status, what happened, which device, and what to
do next. Click any warning to **Investigate** it, turn it into a **Case**
with one button, and watch every agent task in the visible **Agent
Actions** log — agents auto-create Cases and auto-close them only when
verified, so there is no silent automation. Patching and app changes need
your consent and Confirm-it's-you first. Self-hosted, no subscription,
your logs never leave your network.

## Features at a glance

- 🔎 **Investigate** — every warning clickable: devices, destinations, ports explained, timeline, evidence, what-to-do-next
- 📋 **Cases + Action Needed** — one-button Create Case, Confirm / False alarm / Ignore / Resolve, handled warnings turn green
- ⭐ **Agent Actions** — visible plain-English log of every agent task, expandable tech detail, weekly report
- 📥 **Universal log receiver** — syslog, CEF/LEEF/JSON/XML/CSV auto-detect, NetFlow/IPFIX, sFlow, SNMP traps, API/file import; unknown logs stored, never dropped
- ⇄ **Log Forwarder** — receive once, fan-out filtered copies to unlimited SIEM/SOC destinations
- 🖥 **OS Logs** — Windows Event Log, Linux journald/auth, macOS Unified Log live via agent; Android/iOS import
- 🧹 **Installed Apps** — unused/rubbish score with reasons, Check update / Update / Uninstall / Rescan machine, never auto-uninstalls
- 🩹 **Auto-patch (sample)** — dry-run, consent once/always, Confirm-it's-you, signed allowlisted jobs, reboot always separate
- 📊 **Custom Dashboard + Report** — drag/resize widgets, visual summary, Essential Eight at a glance, detailed PDF
- 🎨 **Themes** — Purple (default), White, Kirra, Midnight, Ocean; saved in your browser
- 🔔 **Notifications + Ticketing** — email SMTP, Telegram, signed webhook, weekly report PDF
- 🪟 **Windows native** — GUI server installer + agent tray, no Docker/WSL needed; Linux + ISO too
- 🔐 **Security** — HTTPS, TOTP 2FA, passkey, case-insensitive usernames, Essential Eight minded, LAN-only

![Sample screenshot: Themes — Purple, White, Kirra, Midnight, Ocean](docs/screenshots/31-themes.png)

![KirraWatch Dashboard — real portal, demo data](docs/screenshots/28-dashboard.png)

![Sample screenshot: Report visual summary and Essential Eight](docs/screenshots/29-report-visual.png)

**Monitor any firewall, router or server log in plain English.**
Enterprise-grade SIEM / SOC, simplified: Investigate, Cases, Agent Actions,
OS Logs for every device, installed-apps cleanup suggestions you confirm,
log forwarding to many SIEMs, ticketing to your own system, consent-first
auto-patch and weekly reports — on Linux, ISO, or native Windows (no Docker/WSL) — traffic-light status, what
happened, what to do next, Network Health and ASD Essential Eight standing,
with HTTPS, TOTP 2FA, passkey login and KirraNAS single sign-on.
By Rasel Mahmud / Kirra Sync AU.

▶ **Try the live demo** (sample data, nothing to install): https://kirrasyncau.github.io/KirraWatch/demo/

> **GitHub About (repo description):** Monitor any firewall, router or
> server log in plain English — OS Logs, Apps cleanup, Log Forwarder,
> Investigate, Cases, Agent Actions, ticketing, auto-patch, weekly reports.
> Native Windows GUI installer (no Docker/WSL), Linux + ISO. LAN-only.
> (Owner: paste this exact text into GitHub About ⚙ — code cannot set it.)

## ⭐ Agent Actions — see everything your agents do

Most portals hide agent work in raw logs. KirraWatch shows it: a visible **Agent Actions** log in the menu reports every agent task in plain English — which device, what was done, what happened — with expandable technical detail. Agents auto-create a Case for each job and auto-close it **only when verified**; anything waiting on you sits in **Action Needed** with a count badge, and the weekly report summarises it all. No silent automation.

![Sample screenshot: universal log receiver — any firewall/router/server log, auto-detect formats, normalised plain-English events](docs/screenshots/16-universal-logs.png)

![Sample screenshot: OS Logs timeline — Windows/Linux/macOS live, Android/iOS import, plain English, ticketing](docs/screenshots/17-os-logs.png)

![Sample screenshot: ISO first-boot shell banner — logo, version, hostname, portal IP](docs/screenshots/18-iso-first-boot.png)

![Sample screenshot: KirraWatch Windows GUI installer — checks, folders, admin, firewall LAN tickboxes, service + health, tray](docs/screenshots/19-windows-server-installer.png)

![Sample screenshot: Installed Apps unused/rubbish suggestions you confirm, alert Confirm/False alarm/Ignore, Log Forwarder fan-out](docs/screenshots/20-apps-alerts-forwarder.png)

## Screenshots

![KirraWatch plain-English summary (demo data)](docs/screenshot-summary-sample.png)
![KirraWatch dashboard (demo data)](docs/screenshot-dashboard.png)
![KirraWatch weekly report (demo data)](docs/screenshot-report-sample.png)
![KirraWatch Cases how-to](docs/screenshot-cases-howto.png)
![KirraWatch Help Centre](docs/screenshot-help-centre.png)
![Sample screenshot: full menu — top nav + floating dock](docs/screenshots/23-full-menu.svg)
![Sample screenshot: Action Needed cleared — handled warnings turn green](docs/screenshots/21-action-needed-cleared.svg)
![Sample screenshot: grouped searchable dropdowns, demo devices only](docs/screenshots/24-dropdowns.svg)
![Sample screenshot: Settings submenu — Security, HTTPS/2FA/passkey](docs/screenshots/26-settings-submenu.svg)
![Sample screenshot: responsive windows, wide + narrow](docs/screenshots/30-responsive.svg)

Live at Rasel's site 27 Dec 2026: dedicated LXC, gateway syslog + flow
records, 10 agents (9 Linux + Windows), Report/Network Health/Essential
Eight, Cases, Help Centre, HTTPS own CA, TOTP 2FA, passkey, KirraNAS SSO.
Universal log ingestion, OS Logs, ticketing, Apps/alert decisions,
Log Forwarder, Dashboard, Report visuals, Integrations main settings,
responsive windows and Themes added 28 Dec 2026 — built, pushed and
deployed live; v0.5.0 released 28 Dec 2026 (ISO follows as a separate
release update). v0.5.3 (30 Dec 2026): `kirrawatch.local` hostname
inclusion, hostname column alongside IP address, and public `/health`
(below); live deploy verified 30 Dec 2026 (`/health` ok 0.5.3, login
200, hostname resolves, real agent hostnames shown with IPs). GitHub
release not yet published — release pack ready for the owner to publish.
Update process: [docs/UPDATE-SOP.md](docs/UPDATE-SOP.md) · [CHANGELOG.md](CHANGELOG.md)

Feature research/matrix: [docs/FEATURE-MATRIX.md](docs/FEATURE-MATRIX.md)

How-to + SOP (Cases workflow, Help Centre, ? help buttons): [docs/HOW-TO-AND-SOP.md](docs/HOW-TO-AND-SOP.md) — also in portal **Help ?** tab and `/api/help.pdf`.

Security (HTTPS own CA, TOTP 2FA, passkey, KirraNAS SSO): [docs/SECURITY-SSO.md](docs/SECURITY-SSO.md)

Part of the Kirra family (KirraEncode, KirraBackup, KirraWatch) by
Rasel Mahmud / Kirra Sync AU. Python standard library only — no dependencies.

## Features

- **Plain-English SIEM agent summary** at top of Overview: traffic-light status
  (green/amber/red), what happened, action needed yes/no, warnings ranked with
  click-arrow expandable explanations and suggested actions, numbers explained
  in plain words — no jargon needed
- **Network health panel/report**: did the network drop? WAN/ISP silent-gap
  detection (every source quiet at once), client disconnect clusters,
  DHCP/session connected-duration pattern, gateway/AP evidence with
  timestamps, plain-English verdict + action, "how KirraWatch found this",
  and a button to the disconnect logs in Events / Hunt (search `disconnected`)
- **Essential Eight (ASD) panel**: where you stand on all 8 controls in plain
  English — evidence from your sources, gaps, actions, expandable arrows.
  Indicative guide from logs only, **not a formal audit or maturity claim**
- **Window controls on every section/card**: minimize/collapse, maximize,
  fullscreen, expand/collapse all — state remembered in the browser
- **SOC panels**: asset inventory (friendly hostname first, IP small;
  gateway/endpoint/agent names then reverse DNS/mDNS; unknown-device plain
  warning; summaries for users / managers / board), identity/MFA, patch &
  vulnerability, backup health, weekly plain-English report — branded HTML in a new tab (`/report`),
  professional A4 PDF download (`/api/report.pdf`), text (`/api/report.txt`),
  response playbooks, gateway-inventory / endpoint-manager / backup integration hooks
- **Universal log ingestion — any firewall, router or server log:**
  syslog UDP+TCP **5514** (RFC3164/RFC5424, newline + octet-counted TCP),
  NetFlow v5/v9 + IPFIX UDP **2055**, sFlow UDP **6343** (sampled = estimate),
  SNMP traps UDP **1162** (community string never stored), and
  API/webhook/file import `POST /api/ingest` + `/api/ingest/file`.
  Formats auto-detect: **CEF, LEEF, key=value, JSON, XML, CSV** (header or
  headerless), intrusion-detection JSON, network-connection JSON,
  Windows/Linux device logs, endpoint-manager alerts and KirraWatch Agent
  events. Categories auto-recognised: firewall, **DNS, DHCP, VPN,
  RADIUS/login, web/proxy/WAF, email gateway, antivirus/EDR**, intrusion,
  vulnerability, file-integrity, flow and device. Every event normalises to
  one schema (device, user, source/destination, action, category, severity,
  format, plain-English explanation + original raw). **Unknown formats are
  stored raw and searchable — never dropped.** Optional source allowlist +
  per-sender rate limit (`ingestion` config); LAN only.
  Compatibility detail: common vendor log shapes are auto-detected
  internally — you never pick a brand.
- **Source breakdown**: where data came from (firewall/gateway, flow
  records, endpoint manager, server/application logs…), events/blocked per
  source, last received, devices; source badge on every finding and event
- Enrichment: severity 1–10, risk, category, **MITRE ATT&CK mapping**,
  service name, public/private scope, threat-intel IP/CIDR matching
- Visual KirraNAS-style tabs: Overview, Events/Hunt, Cases, **Report**
  (weekly report in a new tab, PDF, text, Network Health and Essential
  Eight summaries), Threat Intel, Integrations, Settings — cards, donut,
  timeline, bar charts
- **Clickable alert investigation**: every summary warning/alert has 🔎 Investigate — devices (name + IP), destinations, ports, countries, timeline, related activity, latest 100 evidence events, verdict + next actions, one-click Events/Hunt, Create Case, copy summary.
- **One-button Create Case from Events**: every Events/Hunt row and Investigate evidence row has Create Case — auto-creates the case with title/severity/device/evidence, plain-English mitigation suggestions for that event type, and a tickable checklist (persisted, timeline-audited). Duplicate guard: an open case for the same device+category/event is opened instead of creating a second one. No manual hunting.
- **Auto-patch Phase 1 SAMPLE (Linux security, consent-first)**: Investigate/Cases → **Patch now (sample)** → dry-run exact packages → per-device consent (once / always security / always all / ask before reboot, revocable, 90-day re-confirm, optional maintenance window) → step-up confirmation ladder — passkey if enrolled, else password + TOTP if TOTP on, else re-enter full login credentials (username case-insensitive, password case-sensitive) with a warning to set up MFA; no separate master password, login lockout, 5-minute elevation, audit records method; admin policy **Require MFA for privileged actions** (Settings → Security, recommended ON, sample default OFF) blocks always-consent/Reboot now until MFA enrolled, one-time patch still credential re-entry → signed allowlisted apt job only (HMAC, per-device revocable key, expiry/nonce/replay guard; **no arbitrary shell/scripts from the portal**). Agents are always named by device — `KirraWatch Agent — hostname (IP)` — in warnings, Investigate, Cases, consent/reboot prompts, Agent Actions, weekly/PDF and audit. Patch case auto-creates/links (one open case per device, normalised checklist) and **auto-closes only when verified** (patch success + re-scan 0 security pending + no reboot waiting + device healthy/reporting; closed-by records the device agent). Reboot-required goes to the **Action Needed** list + popup (Reboot now with step-up / Snooze 1h / Tonight / Later / Open Case; badge count, age escalates weekly), never auto-rebooted. **Sample patches/reboots nothing on any real device** — real run only on a named test device Rasel picks (`agent/patch_executor.py`). Essential Eight: patch operating systems/applications. **Every agent patch/action is logged** (Cases → Agent Actions log) and summarised in the weekly report + PDF (patches per device agent, auto-closed verified, pending reboot age, failures, consent changes).
- **OS Logs — every device timeline in plain English:** one **OS Logs**
  menu (nav + floating dock) with OS/device/category filters and search by
  user/device/Event ID. **Live agent capture:** Windows Event Log channels
  (Security, System, Application, Setup, PowerShell, Defender, Firewall,
  RDP, Task Scheduler, Windows Update; RecordId bookmark), Linux
  journald/auth/sudo/SSH/kernel/systemd/package/cron/firewall (cursor
  bookmark), macOS Unified Log auth/install/crash/network (Apple may redact
  private values). Event ID/subsystem explained in plain English;
  Investigate + Create Case from any row; weekly OS summary.
  **Android/iOS honest limit:** import bugreport/logcat or
  sysdiagnose/logarchive text/ndjson + device health — mobile sandboxes do
  not stream full system logs live. Bookmark/offset dedupe, offline queue,
  per-cycle rate limit, privacy scrub of password/token values.
  API: `POST /api/agent/os-logs` (agent token), `GET /api/os-logs`,
  `POST /api/os-logs/import`.
- **Ticketing — your own ticketing system:** Settings → Ticketing sends
  **job complete, case created/closed, critical and weekly OS logs** by
  email (reuses Notifications SMTP) and/or signed webhook, with your
  subject/body templates (`{event} {case} {device} {plain} {tech} {portal}
  {severity}`), PDF/CSV attachment option, weekly schedule you manage,
  test button, queue + retry/backoff + dedupe, every send/failure in
  Agent Actions.
- **Installed Apps — unused/rubbish suggestions, you confirm:** agent
  0.4.0 lists installed apps (Windows uninstall registry, Linux
  dpkg/rpm/pacman, macOS /Applications): name, publisher, version, size,
  install date, last used where the OS provides it, start-up. Portal
  **Apps** tab scores likely unused/rubbish (not used 180+ days, large,
  start-up, duplicate version, bundled toolbar/trial/cleaner, unknown
  publisher) with plain-English reasons + reclaimable MB. **Never
  auto-uninstalls** — Keep / Ignore / Review later / Remove confirmed,
  then uninstall in the OS before imaging and re-run inventory. Decisions
  audited + Agent Actions, preserved across agent re-reports.
  Each row **Action ▾**: Investigate app (score reasons, related Events/OS Logs, next steps), Create Case, Search Events, Search OS Logs, Copy details, Keep / Ignore / Review later, Check update (winget read-only, older → newer), Update/Uninstall, Turn startup on/off and Open location — device actions only with consent (Update: once or always app updates; Uninstall/startup/open-location: one-time only) + Confirm-it's-you, signed allowlisted agent job, no arbitrary shell, unknown winget id/location blocked plainly, Case + Agent Actions (SAMPLE mock executor — nothing really changes yet). API: `POST /api/agent/apps`, `GET /api/apps`,
  `POST /api/apps/status`, `POST /api/apps/action`;
  agent `--apps-once`, `--apps-plan`.
- **Alert decisions — Confirm / False alarm / Ignore:** Cases → Alert
  decision card. Confirm real, mark False alarm, or Ignore/suppress
  matching alerts by rule, device, category or device+category with
  expiry (default 30 days) and reason — e.g. an expected endpoint-manager
  login red alert. Resolve/Reopen manage the case. Suppressed alerts are
  hidden until expiry/removal; **events stay stored and searchable**.
  Every decision: case timeline + audit + Agent Actions. Resolved/
  closed/false-alarm/ignored cases leave **Action Needed** and the
  warnings list immediately; Reopen brings them back (new matching
  events after a resolution also return the warning). Click the
  KirraWatch logo/title at the top from anywhere for Overview + top.
  API: `POST /api/alerts/disposition`, `GET /api/alerts/suppressions`.
- **Windows agent tray icon (0.5.0):** KirraWatch logo near clock —
  Status, Open portal, Pause/Resume logs, Apps inventory now, Update
  check, Restart agent, Logs, Uninstall; autostart at logon, upgrade
  keeps config/token. Linux/macOS tray plan: `docs/TRAY-PLAN.md`.
- **Log Forwarder — receive once, fan-out to many SIEM/SOC:** many
  gateways/firewalls allow only **one** SIEM/syslog destination. Point
  that one destination at KirraWatch (syslog 5514, flow 2055);
  KirraWatch stores/analyses and forwards a filtered copy to many
  destinations — **syslog, CEF, JSON or signed webhook** over
  UDP/TCP/TLS/HTTPS, per-destination min-severity/category/vendor/action
  filters, rate limit, queue + retry/backoff (max 5, deferred not
  dropped), test button, queue status, every test/failure in Agent
  Actions. Webhook secret encrypted, step-up to change. Gateway APIs
  usually give device/client inventory + health, **not** the full event
  log — events are push syslog/flow, so receive-once relay is the
  reliable path to a second SIEM; API polling enriches names only.
  Settings → Log Forwarder. API: `GET/POST /api/forwarder*`.
- **Comparison / trial mode — keep your existing provider:** run
  KirraWatch in parallel on the same events, no production disruption.
  Four feeds: relay in the middle (gateway's one SIEM destination →
  KirraWatch → Log Forwarder copy to your provider), provider collector
  tee, SPAN/flow duplicate, or API poll (inventory/health enrichment
  only, not the full event log). Side-by-side report over 2–4 weeks:
  same-event coverage, plain-English verdict, time to investigate,
  Cases, false-alarm handling, weekly report — prove better analysis,
  not more alerts. Guide: [docs/COMPARISON-TRIAL.md](docs/COMPARISON-TRIAL.md).
- **ISO sample scaffold (planned, no ISO published yet):** same Debian
  live-build base as KirraNAS — KirraWatch default main app, optional
  user-choice Wazuh/KirraNAS/KirraBackup/KirraGate/KirraNVR
  (`iso/apps.conf`), first-boot portal IP banner with KirraWatch shell
  branding (logo, name, version, hostname, portal IP — KirraNAS style),
  setup-wizard admin + TOTP/passkey, syslog/flow ports, agent enrol.
  amd64 first; i386 KirraWatch-only lite feasibility in
  [docs/ISO.md](docs/ISO.md). Build: `./build-iso.sh --dry-run`, then on a
  Debian live-build host `sudo ./build-iso.sh`, SHA256 + `iso/vm-test.sh`.
- **Windows GUI installer sample — native service, no Docker/WSL:**
  for Windows users with no Linux experience. Wizard checks
  Windows/RAM/disk/ports, install + data folders
  (`Program Files` / `ProgramData`, data kept on upgrade), admin setup
  (hashed), firewall LAN-only tickboxes (portal 8767, HTTPS 9443, syslog
  5514, flow 2055, sFlow 6343, SNMP 1162), registers auto-start service
  `KirraWatchServer`, health check, open portal, optional enrol this PC
  as agent, tray app (Open/Status/Restart/Logs/Update/Backup).
  EXE + MSI desktop build kit (`windows-server/Build-KirraWatchServer.cmd`,
  WiX 5.0.2 pinned, SHA256 verified); uninstall asks delete-data
  (silent keeps data unless `KIRRA_DELETE_DATA=1` / `/DELETEDATA=1`);
  unsigned sample — SmartScreen More info → Run anyway (trusted build
  only). WSL optional advanced guided route documented, not default.
  Sample: build + test on a Windows desktop/VM before release claim.
  Guide: [windows-server/README-WINDOWS-SERVER.md](windows-server/README-WINDOWS-SERVER.md).
- **Floating dock navigation**: minimised Menu/Action/↑Top dock bottom-right on every portal page; Action Needed first in menu with live count badge (greyed at 0), dock Action button jumps to pending list, current section highlighted, Esc/outside closes, hidden in print/PDF.
- **Notifications (Kirra standard)**: Settings → Notifications — email SMTP wizard (Gmail/Microsoft/custom presets, App Password, test email), Telegram bot (test, weekly PDF document), generic webhook for Discord/Slack/Teams/n8n (optional HMAC signing), WhatsApp planned via official Business API only. Event tickboxes (critical, Action Needed, case created/closed, patch done/failed, weekly report), weekly schedule with PDF attached to email/Telegram and summary+link to webhook, queue + retry/backoff + dedupe/rate-limit, secrets encrypted/masked with step-up to change, every send/failure in Agent Actions plain + tech detail.
- **Guides with sample screenshots**: [End-User Guide](docs/END-USER-GUIDE.md) (warnings, Patch now, consent, Confirm it's you, dry-run, Cases, Agent Actions, reboot popup, Action Needed, weekly report, FAQ, what never to approve) and [Tech SOP](docs/TECH-SOP.md) (normalised flow/checklists, RACI, consent policy, reboot escalation, failure/rollback, weekly audit review, Essential Eight evidence, onboarding/de-enrol, troubleshooting). Also in portal Help ? topics; screenshots in `docs/screenshots/` (mock data, labelled SAMPLE).
- Cases/incidents built in; CSV/JSON export; config GUI for thresholds,
  retention, webhook, indicators and integration links
- **HTTPS with own CA**: portal `https://kirrawatch.local:9443/`, CA download
  `/kirrawatch-ca.crt` (trust once per device; check SHA-256 fingerprint in
  Settings → Security). HTTP 8767 redirects browsers, agent ingest stays
- **Login hardening**: username not case-sensitive (`Rasel`=`rasel`, Kirra
  standard; password stays fully case-sensitive), admin password (PBKDF2, lockout, expiring Secure
  session) + **TOTP 2FA** with recovery codes + **passkey/WebAuthn ES256**
  (hostname + HTTPS required, browsers reject passkeys on IPs)
- **KirraNAS SSO**: landing-page login (KirraNAS 2FA/passkey) → gatekeeper
  signed headers → KirraWatch signed in; local login remains app fallback
- KirraNAS app-store manifest: `kirranas-app.json` (native + Docker)
- SQLite storage with retention pruning (default 30 days)
- Dashboard on port **8767**: events/blocked/allowed/threats (24h),
  top source IPs, top destination ports, top countries, hourly timeline,
  recent events with text/action/vendor search
- Alert rules v1: block-rate spike, port scan, auth brute force, threat-intel hit,
  possible beaconing, high-risk ports —
  shown in the dashboard, optional webhook POST
- Demo mode with realistic sample universal log events (firewall, DNS, DHCP, VPN, RADIUS, web, email, endpoint, unknown raw)
- **Endpoint-manager receiving**: manager forwards agent alerts to the
  KirraWatch webhook (token) or syslog JSON/CEF 5514 — setup guide GUI,
  downloadable integrator script, test alert (compatibility detail in
  docs/WAZUH.md)
- **KirraWatch Agent 0.5.0** (`agent/`): lightweight Windows/Linux/macOS direct
  agent — heartbeat inventory, patch, antivirus, firewall, login, FIM,
  **OS Logs capture** (`--os-logs-once`, `--os-logs-plan`), token + TLS,
  tray/status GUI, sample installers
- Optional endpoint-manager auto-configuration: one-click install, CEF event forwarding, agent commands (see below)

## Installation

Same pattern on every route: install → first-run **setup wizard**
(create your admin login, trust the CA, enable TOTP/passkey) → open
`https://kirrawatch.local:9443/` → enrol agents with the **existing
agent token** from Integrations → KirraWatch main settings. LAN only —
never port-forward 8767/9443/5514/2055/6343/1162. Screenshots below are
demo/sample captures (labelled SAMPLE, demo devices only — no live
hostnames, IPs or credentials).

| Route | Best for | Install | Update | Uninstall |
|---|---|---|---|---|
| **Native (Debian/Ubuntu)** | A Linux server/VM, simplest | One-command `install.sh` (below) | Re-run the same command; config/state preserved | `install.sh --uninstall` (add `--purge` to delete `/opt/kirrawatch`) |
| **Docker** | Hosts already running Docker | `docker compose up -d --build` | `git pull`, then `docker compose up -d --build` | `docker compose down` (add `-v` only to delete data volumes) |
| **Proxmox LXC** | Proxmox home lab | `lxc/create-proxmox-lxc.sh`, then `lxc/install-in-lxc.sh` inside | Re-run the native installer inside the container | Back up, then stop + destroy the container |
| **Windows server EXE/MSI** | Windows PC/server, no Linux | `KirraWatchServer-Setup-<version>.exe` / `.msi` wizard | Run the newer EXE/MSI; `ProgramData` config/data kept | Programs and Features; asks delete-data (silent keeps data unless `KIRRA_DELETE_DATA=1` / `/DELETEDATA=1`) |
| **Windows agent EXE/MSI** | Each Windows device to monitor | `KirraWatchAgent-Setup-<version>.exe` / `.msi`, paste server address + existing token | Run the newer EXE/MSI; config/token kept, tray replaced | Tray menu → Uninstall, or Programs and Features |

> Honest status (0.5.3): Windows server + agent tray/installer
> **source** is in this repo (Inno/WiX, pinned 0.5.3); no EXE/MSI has
> been built from it or install/upgrade/tray/uninstall tested on a real
> Windows desktop yet. Build on a Windows desktop with the one-command
> build kits, verify SHA256, test, then distribute. Unsigned builds may
> show SmartScreen — More info → Run anyway, trusted build only.

### 1. Native (Debian/Ubuntu)

One command — installs Python, downloads KirraWatch to
`/opt/kirrawatch`, creates a systemd service and starts it:

```bash
curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraWatch/main/install.sh | sudo bash
```

Then open `https://kirrawatch.local:9443/` (installer adds the name to
the server's own hosts file and installs avahi-daemon/mDNS when
available; if a client still cannot resolve it, add one router/DNS/hosts
entry `kirrawatch.local` → host IP; download/trust the CA from
`http://<host>:8767/kirrawatch-ca.crt` first). Add `--with-docker` for
the one-click Docker installs in the dashboard:

```bash
curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraWatch/main/install.sh | sudo bash -s -- --with-docker
```

Options: `--with-docker` / `--no-docker`, `--branch NAME`, `--dry-run`
(print actions, change nothing), `--uninstall` (add `--purge` to also
delete `/opt/kirrawatch`). **Update:** re-running the installer updates
in place and preserves `config.json` and state; verify `GET /health`
shows the new version afterwards.

Manual install:

```bash
git clone https://github.com/KirraSyncAU/KirraWatch.git
cd KirraWatch
cp config.example.json config.json   # edit as needed
python3 app.py                       # https://kirrawatch.local:9443/ + http://localhost:8767/ redirect
```

### 2. Docker

```bash
git clone https://github.com/KirraSyncAU/KirraWatch.git
cd KirraWatch
cp config.example.json config.json   # edit as needed
docker compose up -d --build
```

Then the same wizard at `https://kirrawatch.local:9443/` (or the host
IP first, then set up the hostname/CA). **Update:** `git pull` +
`docker compose up -d --build`. **Uninstall:** `docker compose down`;
your config/data stay unless you also delete the volumes (`-v`).

### 3. Proxmox LXC

On the Proxmox host: `lxc/create-proxmox-lxc.sh` (CT 122 by default),
copy this repo into the container, then run `lxc/install-in-lxc.sh`
inside. Then the same wizard/token steps as native. **Update:** re-run
the native installer inside the container (config/state preserved).
**Uninstall:** back up the container first, then stop + destroy it.
Live-verified route: KirraWatch 0.5.3 runs this way with `/health` ok,
login 200 and `kirrawatch.local` resolving.

![Sample screenshot: ISO first-boot shell banner — logo, version, hostname, portal IP](docs/screenshots/18-iso-first-boot.png)

### 4. Windows server EXE/MSI (native service, no Docker/WSL)

Run `KirraWatchServer-Setup-<version>.exe` (or the `.msi`): the wizard
checks Windows/RAM/disk/ports, sets install + data folders
(`Program Files` / `ProgramData`, data kept on upgrade), creates the
admin login (hashed; add TOTP/passkey after, in Settings → Security),
shows LAN-only firewall tickboxes (portal 8767, HTTPS 9443, syslog
5514, flow 2055, sFlow 6343, SNMP 1162), registers the auto-start
`KirraWatchServer` service, health-checks `/health`, opens the portal
and starts the tray. Guide:
[windows-server/README-WINDOWS-SERVER.md](windows-server/README-WINDOWS-SERVER.md).

![Sample screenshot: KirraWatch Windows GUI installer — checks, folders, admin, firewall LAN tickboxes, service + health, tray](docs/screenshots/19-windows-server-installer.svg)

**Update:** run the newer EXE/MSI over the top — config/data in
`ProgramData` are kept and the old tray is stopped so the new icon
shows. **Uninstall:** Programs and Features; it asks whether to delete
data (silent uninstall keeps data unless `KIRRA_DELETE_DATA=1` /
`/DELETEDATA=1`). Build kit: `windows-server/Build-KirraWatchServer.cmd`
(one command, WiX 5.0.2 pinned, SHA256 verified).

![Sample screenshot: one-command Windows EXE+MSI build, sizes + SHA256 verified](docs/screenshots/14-build-windows.svg)

Native Windows is the default. For a full Linux VM on Windows (real
LAN log receiving, External virtual switch, own LAN IP) use
**Hyper-V**; **WSL2** is a trial/learning route on one PC (NAT by
default, UDP syslog/flow limits, stops when Windows sleeps).
Step-by-step guide with honest limits:
[docs/WINDOWS-HYPERV-WSL.md](docs/WINDOWS-HYPERV-WSL.md).

### 5. Windows agent EXE/MSI (per device)

First copy the token (next section), then run
`KirraWatchAgent-Setup-<version>.exe` (or `.msi`) on each Windows
device: paste the KirraWatch server address
(`https://kirrawatch.local:9443` or the server LAN address) and the
**existing** agent token, Finish, then verify the device appears in
the portal (Overview/Assets, hostname beside IP). The tray icon near
the clock shows Status, Open portal, Pause/Resume logs, Apps
inventory now, Update check, Restart agent, Logs and Uninstall;
auto-start at logon, upgrade keeps config/token.

![Sample screenshot: KirraWatch agent tray icon and menu](docs/screenshots/22-agent-tray.svg)

### First-run setup wizard (every route)

1. Open `https://kirrawatch.local:9443/` — first run opens `/setup`.
2. Create your own admin login (recommended; username is
   case-insensitive, password is case-sensitive), or continue without
   login only on a fully trusted LAN — anyone who can reach port 8767
   could then see your logs.
3. Trust the KirraWatch CA once per device (`/kirrawatch-ca.crt`;
   check the SHA-256 fingerprint in Settings → Security).
4. Settings → Security: enable TOTP 2FA and/or register a passkey
   (passkeys need the hostname over HTTPS, never an IP).
5. Behind KirraNAS, the landing-page login + signed SSO headers sign
   you in; local login stays as fallback.

![Sample screenshot: Settings — Security, CA trust, 2FA, passkey](docs/screenshots/26-settings-submenu.svg)

### Agent token panel (Integrations → KirraWatch main settings)

The token panel is always visible there: **Agent URL** filled in,
the warning *"Installing another agent? Use the existing token — do
not generate a new one"*, and the token hidden until you enter the
admin password and click **Show existing** (then **Copy** / **Hide**;
it auto-hides after 60 seconds). **Generate NEW** replaces the existing
token — only when rotating, and then every agent must be updated.
Never share the token in chat, email or screenshots.

### Update / uninstall checklist (every route)

- Back up config/state first (`config.json` + data folder / container
  backup / `ProgramData`).
- Update in place with the same route's installer; config, token and
  history are preserved.
- Verify after update: `GET /health` version, login, one agent
  heartbeat, hostname beside IP in Events.
- Uninstall keeps data by default; delete-data/purge is always a
  separate, explicit choice.

## Quick start

```bash
python3 app.py --demo     # try it with sample data
python3 app.py            # real use; copy config.example.json to config.json first
```

Open `https://kirrawatch.local:9443/` (CA trusted, hostname in DNS/hosts).

## Point any device at it

Use the KirraWatch host's LAN IP. No brand to pick — formats auto-detect.

- **Any firewall / router / switch / server / NAS / application:**
  remote syslog → KirraWatch IP, UDP or TCP port **5514**. Enable the log
  categories you want (traffic, threat/intrusion, authentication, DNS,
  DHCP, VPN, web, email…). CEF/LEEF/key=value/JSON/XML/CSV inside syslog
  are recognised automatically.
- **Traffic flow:** NetFlow/IPFIX exporter → UDP **2055**;
  sFlow exporter → UDP **6343** (sampled figures are estimates).
- **Device status:** SNMP trap destination → UDP **1162**.
- **API / webhook / file import:** `POST /api/ingest` (or
  `/api/ingest/file?filename=logs.csv`) with header
  `X-KirraWatch-Token: <ingestion.api_token or agent token>`, body JSON /
  NDJSON / CSV / XML / plain log lines. Response counts events by format
  and category.
- **Safety:** LAN only, never port-forward receiver ports. Restrict
  senders with `ingestion.allowed_sources` (IPs/CIDRs) and tune
  `ingestion.rate_limit_per_minute` if a device is noisy.

## Configuration

See `config.example.json`: web/syslog/flow/trap ports, UDP/TCP toggles,
ingestion allowlist/rate-limit/API token, database path, retention days,
webhook URL, alert thresholds.

## API

- `GET /health` — public LAN health JSON (no login, no secrets/log data):
  `status`/`version`/`uptime_seconds`/`checks`, 200 ok / 503 not ok;
  `HEAD /health` same status/headers, no body (KirraNAS/probe standard)
- `GET /api/stats` — 24h counts, top lists, timeline, current alerts
- `GET /api/events?q=&action=&vendor=&limit=` — search events
- `GET /api/wazuh`, `GET /api/wazuh/health` — Wazuh status/health
- `GET /api/wazuh/setup`, `GET /api/wazuh/integrator.py` — receiver setup guide/script
- `POST /api/wazuh/install|settings|test|receiver-test` — guarded (same-site header/referer)
- `POST /api/ingest`, `POST /api/ingest/file` — universal log import (JSON/NDJSON/CSV/XML/plain), `X-KirraWatch-Token`; returns received + formats + categories
- `POST /api/wazuh/webhook` — endpoint-manager alerts (JSON/list/NDJSON/CEF/syslog), `X-KirraWatch-Token` (compatibility path)
- `POST /api/agent/heartbeat`, `POST /api/agent/events` — KirraWatch Agent direct, `X-KirraWatch-Token`
- `POST /api/agent/token/show` — reveal existing agent token, signed-in admin + admin password only, `no-store`

## Security

**LAN only.** First run opens the setup wizard (`/setup`): create your own admin login (recommended), or continue without login — then anyone who can reach port 8767 can see
your firewall logs. Do not port-forward it. Add a reverse proxy with
authentication before any wider exposure. Syslog is unauthenticated by
nature — only accept it from your own network.

## Endpoint security manager (optional advanced SIEM)

KirraWatch is the plain-English everyday view; an endpoint security manager adds
full SIEM/XDR: agents, file-integrity monitoring, vulnerability
detection and compliance. The dashboard has a **Wazuh panel** that
auto-configures the connection — no manual wiring:

1. Enter the manager address (the IP agents will use), click
   **Install Wazuh**. KirraWatch writes `wazuh/docker-compose.yml`
   (single-node manager + indexer + dashboard, pinned version),
   generates passwords into `config.json`, writes the manager syslog
   snippet (`wazuh/ossec.conf.snippet.xml`) and CEF rules
   (`wazuh/kirrawatch_rules.xml`), enables event forwarding, and starts
   the stack if Docker is available.
2. Parsed firewall events are forwarded to the Wazuh manager as
   syslog/CEF on UDP 514 (toggle, host and port in the panel;
   **Test send** verifies the path). Ports: 1514/1515 agents,
   514/udp syslog, 5601 dashboard.
3. Agent install commands for Debian and Windows are shown in the
   panel with the manager address filled in. **Open Wazuh dashboard**
   links straight to it; status shows not installed / configured /
   running with a health check.
4. **Receiving Wazuh client data:** agents report to the manager
   (1514/1515 encrypted — KirraWatch does not speak that protocol);
   the manager forwards alerts to KirraWatch. Integrations tab has the
   plain-English setup guide, token generation, integrator script
   download and test alert. Full guide: [docs/WAZUH.md](docs/WAZUH.md).
   Direct alternative: KirraWatch Agent in `agent/`.

Warnings, plainly: Wazuh needs **4GB+ RAM** (8GB recommended) and
`vm.max_map_count=262144` on the host. Generated passwords live in
`config.json` and `wazuh/docker-compose.yml` — **CHANGE-ME**: rotate
them and keep both files private (`wazuh/` is git-ignored). First run
also needs the indexer certificates generated per the Wazuh Docker
docs. Merge `ossec.conf.snippet.xml` into the manager `ossec.conf`
(restrict `allowed-ips` to your LAN) and restart the manager to accept
syslog. Demo mode shows the panel with sample status and sends nothing.

## Roadmap

OIDC/KirraNAS SSO, threat-intel feed sync, geo lookup,
saved searches, Splunk HEC / Graylog GELF forwarding, Sigma rule import.

## License

MIT © Rasel Mahmud

## Copyright

Copyright and takedown notices: see [COPYRIGHT.md](COPYRIGHT.md) — contact **KirraSyncAU@gmail.com**.

Security standard (all Kirra apps, Essential Eight): [docs/SECURITY-ESSENTIAL-EIGHT.md](docs/SECURITY-ESSENTIAL-EIGHT.md)

**Handled warnings turn GREEN:** Handled warnings turn GREEN: closing/resolving a case (matched by category, title, source or device — even older cases with no category saved) turns its warning green '— handled' with case number, leaves Action Needed, and counts new matching events since close without instantly reviving RED. After 24h, if still happening, it reminds again. Reopen brings RED back at once. Events never deleted.

**Full menu everywhere:** Full menu everywhere: Overview, Events / Hunt, OS Logs, Apps, Cases, Agent Actions, Patching, Report, Threat Intel & Rules, Integrations, Help, Settings — in top nav and floating dock menu. Patching and Agent Actions are their own sections. Mobile nav scrolls sideways so nothing is hidden.

**Submenus (every tab):** same neat left submenu structure on all menu tabs — Overview Summary/Warnings/Activity/Network, Events Search/Export, OS Logs Timeline/Weekly/Import, Apps List/Action/Investigate, Cases, Agent Actions Log/Weekly, Patching Dry-run/Consent, Report, Threat Intel, Integrations, Help topics, Settings. One panel at a time, last choice remembered, mobile scrolls sideways, floating dock stays available.

**Custom Dashboard + full width:** 📊 Dashboard tab (next to Overview, also in floating dock menu) is your own page — widgets for overall status, Action Needed, events/blocked/critical/failed logins/open cases (24h), warnings, timeline, top categories/devices/countries/ports, sources, Essential Eight and weekly summary. ✏ Edit layout: drag widgets to move, −/+ narrower/wider, ↕ taller/shorter, × remove, ＋ Add widget, 💾 Save layout (saved in this browser, restored next visit), ↺ Reset. Portal panels now use the full screen width on every tab — no black space on wide monitors. **Responsive screen adaptation:** every window adapts to screen size — wide monitors stretch charts/tables with no dead gaps (Report/Network health/Essential Eight donut scales, bars take the remaining width), narrow screens stack panels, submenus scroll sideways, top nav scrolls, and tables scroll inside their window instead of compressing columns. Screenshot 30.

**Themes (Kirra standard, all repos):** Theme picker in the top header — 🟣 **Purple** (default), ⚪ **White**, ◻ **Kirra** clean light with purple accent, 🌙 **Midnight**, 🌊 **Ocean**. Applies immediately to every window (cards, tables, submenus, dock, floating windows), is saved in this browser (`kirrawatch-theme`) and applied before first paint on the next visit. Same five themes and picker in every Kirra portal/app and live demo, so users get the same choice everywhere. Screenshot 31 (`docs/screenshots/31-themes.png`).

**Floating action window:** Any Apps/Patch command that makes you wait (Check update, Update, Uninstall, Investigate, Create Case, decision, dry-run, Patch now, revoke) opens a floating portal window: progress bar %, current step, plain log, result, and next-step options (e.g. Update… after a check, Agent Actions, Cases). Minimise (–) keeps a small header to reopen and check status; Close (×) dismisses — result stays in Agent Actions.

**Inbuilt confirmation window:** every confirmation in the portal (app update/uninstall/startup/open-location, removal decision, Wazuh install, new agent token, assign case, copy summary, errors) uses KirraWatch's own floating confirmation window — never the browser confirm/alert/prompt popup. Esc cancels, Enter confirms, focus returns to the button you clicked.

**Rescan machine + agent interval:** Apps and OS Logs tabs have a 🔄 Rescan machine button and show the agent check-in interval (e.g. every 5 min, last seen, agent version). Rescan queues a request; the agent picks it up on its next check-in and sends fresh apps inventory / OS logs, then marks it done — result in Agent Actions. Winget ids now come from the agent's real `winget list` plus a wider name map (Capture One 23, .NET Desktop Runtime, VC++ Redistributable, 7-Zip…); unknown-id uninstall gives a plain-English error with Settings > Apps steps, nothing changed.

**Grouped searchable dropdowns:** Grouped searchable dropdowns: device (grouped by OS + reporting/recent/stale), OS category, user/Event ID/channel, Apps status/score, Agent Actions device/action/status and Patching device/platform/scope are searchable comboboxes with counts, an All option, recent/favourite in this browser, and free-text fallback. Options build automatically from live data (`/api/filter-options`) — no manual list to maintain, so new devices/categories appear on their own and long lists stay short by grouping.

- Settings left submenu: General, Notifications, Ticketing, Log Forwarder, Security, Log Receiver — one panel at a time.

**Report at a glance:** Report tab opens with a visual summary — status, big KPI numbers (events/blocked/allowed/serious/failed logins/open cases/Essential Eight/warnings), donut chart for action mix and Essential Eight, bar charts for weekly totals and top categories, Network Health chart, and all 8 Essential Eight controls expanded with evidence bars (evidence seen, not a maturity score; evidence/gap/action/source each). **Open detailed report (new tab)** and **Open PDF (new tab)** show the full formatted report (warnings, evidence, devices, Network Health, Agent Actions, Essential Eight); **Download PDF** saves it. Screenshot 29 (sample).

**Events table:** fixed compressed columns — table has a minimum width with horizontal scroll on narrow screens; Time, Action, Source/Dest IP and Port stay on one line (monospace IPs), Category/Message keep readable minimum widths, Create Case button never wraps. Same for Investigate evidence table.

**Integrations — KirraWatch main settings first:** Integrations opens on ⭐ KirraWatch — main settings: live status, agent token (show/copy/hide, generate new), receiver ports table (portal 8767, HTTPS 9443, syslog 5514 UDP+TCP, NetFlow/IPFIX 2055, sFlow 6343, SNMP traps 1162, API/webhook/file import, KirraWatch Agent) with per-receiver status and agents reporting. Wazuh and other integrations follow in the submenu as optional add-ons.


**Hostname + health (0.5.3):** `kirrawatch.local` is the default portal
hostname (`tls.hostname`): it is always in the server certificate SANs
(with `localhost`, `kirrawatch` and current LAN IPs; the server cert is
regenerated under the same CA if the hostname/IP set changes, so trusted
devices stay trusted), the login page and passkey errors point you to
`https://kirrawatch.local:9443/`, and passkeys require that hostname over
HTTPS (browsers reject passkeys on IP addresses). Resolve it via mDNS
(avahi-daemon, installed by `install.sh` when available), your router/DNS,
or a hosts entry on each client. Version is pinned in `VERSION`,
`kirranas-app.json` (`version`, `health: /health`, `hostname`) and
`GET /health`.

**Hostname column alongside IP address (0.5.3):** Events/Hunt,
investigation, dashboard devices, Cases, Agent Actions and the weekly
report (HTML/PDF/TXT) show separate Hostname and IP address columns
(destination hostname/IP too); CSV export includes hostname/ip_address
fields. Hostname comes from a manual alias, then the agent-reported
name, then LAN reverse DNS/mDNS; plain Unknown when not known, never
invented. Search/sort by hostname or IP.

Windows tray/installer source (from the 0.5.2 kit confirmed by Ashi,
30 Dec) is merged in this repo at 0.5.3 — server + agent tray scripts
and Inno/WiX installers; no EXE/MSI has been built from it or tested
on a real Windows desktop yet — see `docs/TRAY-PLAN.md`. Credit:
founder/concept/project management Rasel Mahmud; developers
Ashi + Arizrah; contact KirraSyncAU@gmail.com.


## Patch machine from KirraWatch portal (0.6.2)
Post-Install tab → **Patch machine — send command to agent**: pick machine,
patch selected apps or ALL, optional schedule, Preview, tick confirm,
Confirm-it's-you, Send. Progress polls to done; result + audit in Agent Actions.

## Post-Install + Agent local portal (0.6.2)
- Server portal ⭐ **Post-Install** tab: pick a reporting machine, tick install allowed apps / patch / uninstall (protected refused) / debloat / customise / Essential Eight / KirraSecure / Intune, Preview, confirm + step-up, Push to agent. Restore point first; result in Agent Actions.
- Agent tray double-click opens the **local agent portal** `http://127.0.0.1:8782/` (this PC only, no login): Dashboard, Post-Install, Patch Applications, Remove Apps, Patch, Status, Log Viewer, Help -> About, ⚙ Configuration, theme. Tray right-click has both portals, labelled with where they go: **Open Watch Agent portal (this PC - 127.0.0.1:8782)** and **Open KirraWatch server portal** (shows the configured server address, refreshed each time the menu opens), plus **Configuration - Watch / NAS / token (this PC)**.
- ⚙ **Configuration** (agent portal): KirraWatch server address + agent token (show/hide; saved token never shown, blank keeps it), optional KirraNAS portal address, check-in minutes, Verify TLS. **Test Watch connection + token**, **Test NAS connection**, **Save configuration**, **Send heartbeat now**, open-server/open-NAS links, beginner guide. Token comes from KirraWatch server portal → Integrations → Generate agent token.


## Patch Applications / Remove Apps tabs (0.6.2)
Separate 🩹 Patch Applications and 🗑 Remove Apps tabs beside ⭐ Post-Install: pick apps, Preview, Apply applies ONLY that section (patch-only / remove-only, backend scope guard — debloat/customise/install/Intune never leak). Cards/List view toggle everywhere (header + section, remembered). Uninstall list dedupes the same app across registry + Store/Appx + winget into one card/row with sources shown; protected apps refused.

## KirraWatch Agent Windows BuildKit (0.6.2)
Unzip the BuildKit, double-click `Build-All.cmd` — auto-elevates and
auto-installs winget/Python/Inno/.NET+WiX/Git/VC++/PyInstaller, then
builds in `downloads\`: `KirraWatchAgent-Setup-0.6.2.exe`,
`KirraWatchAgent-0.6.2.msi`, `KirraWatchAgent-Portable-0.6.2.zip`
(unzip → `Start-KirraWatchAgent.cmd`) and
`KirraWatchAgent-Portable.exe` (UAC once, tray + portal
http://127.0.0.1:8782/, NO login). Installed agent runs heartbeat as
scheduled task "KirraWatch Agent"; config/token in
`%ProgramData%\KirraWatchAgent`. Guide:
`agent/windows-installer/README.md`.


## Post-Install segments (0.6.2)
KirraWatch server portal Post-Install has a left submenu with three
separate segments — **Install**, **Patch**, **Remove** — each applies
only that segment to the picked machine agent (restore point first,
Preview, Confirm-it's-you, popup on that PC, Agent Actions log).
Debloat, Customise and KirraSecure are not in the Watch server portal;
they stay in KirraRescue / KirraDeploy / agent-local Post-Install.
