# Changelog

## 0.6.2 — 31 Dec 2026
- Fix agent local Post-Install on Windows (Rasel screenshot): failed
  with 'charmap' codec can't encode '\u26a1' — generated
  post-install.ps1 was written in Windows default cp1252 while the
  plan summary contains emoji. Script now written UTF-8 with BOM
  (PowerShell 5.1), console output set to UTF-8 in the generated
  script, all agent file/subprocess I/O is explicit utf-8/replace,
  tray + agent set PYTHONUTF8/PYTHONIOENCODING. Regression test
  tests/test_utf8_postinstall.py.

## 0.6.1 — 31 Dec 2026
- KirraWatch server Post-Install restructured (Rasel screenshot):
  left submenu with three separate segments — Install, Patch,
  Remove — each applies only that segment (scope guard in
  postinstall.build_policy, install scope added).
- Debloat, Customise and KirraSecure removed from the KirraWatch
  server portal (UI + backend strip for kirrawatch-policy pushes);
  they remain in KirraRescue / KirraDeploy / agent-local Post-Install.
- Machine picker + restore point retained; Essential Eight / Intune
  shown in Install segment only.
- Agent local portal Patch Applications / Remove Apps blank fix:
  tab remap before toggle, patch pick list (search/select/count/
  Patch ALL), remove search/count, loading skeleton, 60s timeout,
  plain error + Retry/Rescan, installed-apps cache, robust Windows
  registry detection (list-args PowerShell, JSON extract).

## 0.6.0 — 31 Dec 2026
- Fix: agent portal refused to connect from tray. `agent_portal.main()`
  re-parsed argv and exited on tray's `--config/--portal`. Now
  parse_known_args, config path honoured, tray starts portal, waits
  /health, retries once, logs to ProgramData, only opens browser when
  healthy, plain error dialog with log paths otherwise.
- One Kirra Agent for all Kirra apps: Configuration role cards for
  KirraWatch, KirraNAS, KirraDeploy, KirraRescue, KirraSecure,
  KirraBackup & Sync, KirraCloud — each own address + own token,
  Test/Save/Open per role, heartbeat reports roles (no tokens).
  Watch patch/Post-Install unchanged; other roles status/heartbeat
  + scoped commands as each server enables them.
- Installer kills old tray/agent before upgrade (Inno + MSI).
- OS logs: 50-event/~256KB batches, message truncation, per-batch
  retry 2/5/15s, partial-progress queue (deduped), exponential
  backoff 1/5/25/30min, plain sent/queued status (WinError 10053 fix).
- Patch/install/remove commands: Windows toast + tray balloon on
  start, done/failed, reboot-needed; plain+technical log in agent
  Log Viewer and server Agent Actions/audit (who sent, apps, result).


## 0.5.9 — 31 Dec 2026
- Patch finalize: failed agent result shows **failed** (not done), sent-at/attempts tracked, stale sent command auto-requeues after 2h, progress advances while patching with 30-min stale warning. Build-All portable helper path fixed for kit-root runs. KirraWatch ISO held until Rasel confirms patch-from-portal on a real PC.
- KirraWatch portal **Patch machine — send command to agent**: pick a reporting machine, patch selected installed apps or ALL apps, optional daily/weekly schedule, restore point first, Preview, tick confirm + Confirm-it's-you step-up, Send patch command.
- Progress bar/status polls pending → sent/running → done; result (patched / failed-or-current / total) and every push/result recorded in Agent Actions (`patch_machine`) + audit log.
- Agent parses `KIRRA-PATCH-REPORT` and reports counts back. Fixed Patch/Remove scope button quoting in portal JS.

## 0.5.8 — 31 Dec 2026

- ⚙ **Configuration tab in the Watch Agent portal** (Rasel): agent configuration in the portal — KirraWatch server address + agent token (👁 show/hide, saved token never shown, blank keeps saved, remove-token option), optional KirraNAS portal address, check-in minutes, Verify TLS toggle. **Test Watch connection + token** (health + token accepted/rejected, no fake event created), **Test NAS connection**, **Save configuration** (validated, atomic, config file path shown), **Send heartbeat now**, Open KirraWatch server portal / Open KirraNAS portal links, beginner guide. Dashboard server card shows NAS + Configuration button; heartbeat reports `nas_url`; `--nas-url` CLI. Tray menu adds **Configuration - Watch / NAS / token (this PC)** and **Post-Install / Patch / Remove Apps (this PC)** beside both labelled portals. Post-Install / Patch Applications / Remove Apps tabs unchanged (section-only apply).

## 0.5.7 — 31 Dec 2026

- Watch Agent tray menu: both portals, labels clear (Rasel) — **Open Watch Agent portal (this PC - 127.0.0.1:8782)** starts/waits for the local no-login portal, and **Open KirraWatch server portal** shows the configured server address (refreshed every time the menu opens) and opens it. Status message names both portal addresses. Double-click still opens the Watch Agent portal.
- Alignment standard: header, top menu, left submenu and content share one 16px left gutter, full width never centred, submenu flush left, cards stretch evenly (Rasel screenshot feedback).

## 0.5.6 — 31 Dec 2026
- 📦 KirraWatch Agent Windows BuildKit: `Build-All.cmd` auto-elevates + auto-installs winget/Python/Inno/.NET+WiX/Git/VC++/PyInstaller, builds `KirraWatchAgent.exe`, Setup EXE, MSI, Portable ZIP and `KirraWatchAgent-Portable.exe` (UAC once, tray + portal, NO login) with progress/log/fail-loud + SHA256SUMS. Tray `-Open` opens portal health-wait (second launch no longer silent). Scheduled task "KirraWatch Agent" at logon; config/token in ProgramData kept on upgrade, uninstall keep/delete-data prompt. Windows EXE/MSI real build still Rasel desktop proof; nothing published.
- 🩹 Patch Applications + 🗑 Remove Apps separate tabs, apply only that section (backend scope guard).
- Cards/List view option everywhere (persisted), names wrap, uninstall duplicates merged across registry/Appx/winget with sources shown, sort + showing count.

## 0.5.5 — 31 Dec 2026
- ⭐ Post-Install tab in KirraWatch portal (Rasel): pick machine, install allowed apps / patch applications / uninstall detected apps (protected refused) / debloat / customise / Essential Eight / KirraSecure / Intune hash-enrol, Preview plan, admin + Confirm-it's-you step-up, push policy to agent (restore point first), progress/log result in Agent Actions + audit. Same policy/script as KirraRescue portable Post-Install.
- KirraWatch Agent local web portal (tray double-click opens browser): SOP dashboard http://127.0.0.1:8782/ local-only no login — Dashboard, ⭐ Post-Install, Patch, Status, Log Viewer graphics + journal, Help -> About, Settings, theme selector, fixed status colours, floating dock, task/progress bar, beginner guides, loading skeleton/timeout/Retry, no browser popups. Agent executes server-pushed Post-Install and reports result.
- Agent 0.5.5; Windows tray/EXE real proof still desktop test. Nothing published.

## 0.5.4 — 31 Dec 2026
- Login SOP standard applied (Rasel approved): password eye + strength on every password field, Essential Eight recommendation, fixed Good/Caution/Bad/Info status colours, Forgot password help, Continue with KirraNAS (SSO) hint, theme selector, favicon, confirm password on setup, in-app modal + recovery-codes copy/download/print. No browser alert/confirm/prompt popups.


## Unreleased — Help → About standard (Rasel, 30 Dec 2026)
- About card under Help (no separate About tab): version/build, GitHub
  repo + KirraSyncAU org, releases/updates, changelog, credit Rasel
  Mahmud founder/concept/project management + Ashi/Arizrah developers,
  MIT, KirraSyncAU@gmail.com, issue link, Copy system info (no
  passwords/tokens/secrets). Small version in the header clicks to it.
- Windows server + agent tray: About and Copy system info menu items
  with the same details (source only, Windows build/tray untested).

## 0.5.3 — 2026-12-30 — Tray source merged, live deploy verified, docs caught up
- Windows tray/installer source merged into repo main at 0.5.3
  (`14f39ad` tray/installer/build source from the verified BuildKit,
  `0514b66` test/build-kit version coherence): server + agent tray
  scripts (ASCII-only, single-instance mutex, icon beside script,
  ProgramData log, 15-second icon re-assert, hidden-icon guidance),
  Inno/WiX installers pinned 0.5.3 with tray auto-start for all users.
  Source only — no EXE/MSI built or install/upgrade/tray/uninstall
  tested on a real Windows desktop yet. This supersedes the
  "tray source not in this repo head" note in the entry below.
- Live deploy verified 30 Dec 2026: `GET /health` ok 0.5.3, login 200,
  `kirrawatch.local` resolves, hostname-column build (`49bfe52`) live
  with real agent hostnames shown alongside IPs. GitHub release not
  yet published; release pack ready for the owner to publish.
- Docs caught up with head: README hostname-column section,
  End-User Guide + Tech SOP hostname-column notes, TRAY-PLAN status.
- Kirra docs/GitHub standard applied (Rasel 30 Dec): README unified
  Installation section (Native/Docker/LXC/Windows EXE+MSI server+agent
  table + steps, setup wizard, token panel, update/uninstall), more
  demo screenshots as SVG-wrapped PNG, small-icon header kept,
  private-address screenshots unlinked from README, standard
  documented in docs/TECH-SOP.md.
  Credit: founder/concept/project management Rasel Mahmud; developers
  Ashi + Arizrah; KirraSyncAU@gmail.com.

## 0.5.3 — 2026-12-30 — Live /health patch merged back
- The public `GET`/`HEAD /health` patch applied live on LXC128
  (192.168.11.29, verified `{"status":"ok","version":"0.5.3",...}`)
  is merged into repo main so it is not lost on redeploy: same
  payload (status/app/version/uptime_seconds/checks
  database+hostname+https_port, 200/503, Cache-Control no-store),
  with the live patch's runtime `VERSION`-file version fallback.
  Note: the 0.5.3 kit zip on the share still lacks this patch —
  rebuild/replace the kit from repo main before redistributing it.


## 0.5.3 — 2026-12-30 — Hostname inclusion + public /health
- Hostname column alongside IP address (Rasel 30 Dec): Events/Hunt,
  investigation devices/destinations/evidence/related, dashboard devices,
  Cases, Agent Actions and weekly report HTML/PDF/TXT now show separate
  Hostname and IP address columns (dest hostname/IP too); CSV export adds
  hostname/ip_address/src_host/dst_hostname/dst_ip_address. Hostname from
  manual alias, then agent-reported name, then reverse DNS/mDNS for LAN
  addresses only; plain Unknown when not known, never invented. Search by
  hostname or IP; Events Hostname/IP headers sort. Merged Ashi kit
  hostname/alias work into repo with /health + cert SAN regeneration.
- `kirrawatch.local` included end to end: default `tls.hostname`, always
  in server-cert SANs (plus localhost/kirrawatch/current LAN IPs), server
  cert regenerated under the same CA when hostname/IP SANs change (stale
  certs no longer keep old names), login/passkey guidance to
  https://kirrawatch.local:9443/ (passkeys need hostname+HTTPS, not IP),
  installer writes the name into the server /etc/hosts, installs/enables
  avahi-daemon (mDNS) when available, and prints DNS/hosts fallback.
- Public `GET /health` JSON (no login, before HTTP→HTTPS redirect, no
  secrets/log data): status/version/uptime_seconds/checks
  (database/hostname/https_port), 200 ok / 503 not ok; `HEAD /health`
  same status/headers, no body. Installer wait-loop probes /health.
- Version pinned 0.5.3: VERSION, app APP_VERSION, kirranas-app.json
  (version + health=/health + hostname; was /kirrawatch-ca.crt),
  windows-server/version.txt. README/TECH-SOP/END-USER-GUIDE/
  SECURITY-SSO/TRAY-PLAN updated; test T47.
- Windows tray 0.5.2: confirmed by Ashi 30 Dec, kit on the share drive;
  tray source/EXE not in this repo head, so not claimed as included here.
  GitHub release draft held until live deploy (hub5/LXC128) verified.
  Patching remains SAMPLE/mock only. Concept, idea and project
  management — Rasel Mahmud; developers Ashi + Arizrah;
  KirraSyncAU@gmail.com.

## 2026-12-28 — Windows Hyper-V / WSL install guide
- New docs/WINDOWS-HYPERV-WSL.md (Rasel request): native installer vs
  Hyper-V VM (External switch, own LAN IP, recommended for KirraNAS and
  real LAN log receiving) vs WSL2 trial-only (NAT, UDP limits, sleep),
  honest limits, checkpoints are not backups, never WSL for NAS pools.
  README linked. KirraNAS repo update pending Rasel go-ahead after a
  repo safety-check stop on a fresh clone.

## 2026-12-28 — Live demo rebuilt as exact portal
- Demo no longer a separate simplified page: generated from the real
  portal (`tools/build_demo.py`) — same layout, top menu, submenus on
  every tab, Dashboard, floating dock and themes, with sample data only
  (demo-* devices, documentation IPs, DEMO banner). Actions return a
  plain-English sample result and change nothing real. Test T46.

## 2026-12-28 — Themes: Purple, White, Kirra, Midnight, Ocean
- Theme picker in the top header (Kirra standard for all repos/portals):
  Purple (default), White, Kirra (clean light, purple
  accent), Midnight, Ocean. Applies to every window — cards, tables,
  submenus, dock, floating action/confirmation windows — saved in this
  browser (localStorage `kirrawatch-theme`), applied before first paint
  on reload. Live demo same picker/themes (demo default now Purple to
  match the portal). Clean-light theme renamed to Kirra. Help topic, README/guides/SOP updated, screenshot 31, test T45.

## 2026-12-28 — Responsive screen adaptation, all windows
- Every portal window adapts to screen size: Report / Network
  health / Essential Eight donut column sized to content and bars
  take the remaining width (no dead gap in the middle), donut
  scales with screen (clamp), grids/cards stretch to fill, submenus
  scale then scroll sideways under 820px, top nav scrolls under
  1400px, every table auto-wrapped in a scroll window (incl.
  dynamically added) so columns never compress or overflow the
  page, floating windows/modal fit small screens. Detailed report
  page same treatment. Demo/docs updated, screenshot 30.

## 2026-12-28 — Integrations: KirraWatch main settings first
- Integrations now opens on ⭐ KirraWatch — main settings (first
  submenu panel, default): live status, agent token show/copy/hide +
  generate new (moved out of the Wazuh card), receiver ports table
  (portal, HTTPS, syslog, NetFlow/IPFIX, sFlow, SNMP traps, API/
  webhook/file import, KirraWatch Agent) with per-receiver status,
  agents reporting and heartbeat interval from /api/config main
  (no secrets exposed). Wazuh/others follow as optional add-ons.
  Demo/docs updated.

## 2026-12-28 — Events table compressed columns fix
- Events/Hunt + Investigate evidence tables: minimum table width,
  horizontal scroll, Time/IP/Action/Port nowrap (monospace IPs),
  Category/Message readable minimum widths, Create Case nowrap.
  No more per-character IP wrapping.

## 2026-12-28 — Report visual summary + Essential Eight expanded + PDF new tab
- Report tab at a glance: status, KPI numbers, action-mix donut,
  weekly/category bars, Essential Eight donut/gauge/bars, Network
  Health chart; all 8 controls expanded with evidence bars
  (evidence seen, not a maturity score).
- Open detailed report (new tab), Open PDF (new tab, inline
  /api/report.pdf?view=1), Download PDF (attachment). Detailed
  HTML/PDF: at-a-glance charts incl. categories/severity, full
  warnings/evidence/devices/Network Health/Agent Actions/Essential
  Eight with per-control evidence bars. Screenshot 29, demo updated.

## 2026-12-28 — Winget id fix, Rescan machine, agent interval
- Fixed /api/apps/action missing from POST allowlist (app actions
  404'd). Agent reports real winget ids from `winget list`; server
  name map widened + normalised (arch/version/™ stripped, VC++
  Redistributable arch-aware). Unknown-id check/update/uninstall:
  plain-English error, nothing changed, Settings > Apps steps.
- 🔄 Rescan machine button on Apps + OS Logs: queued request, agent
  picks up on next heartbeat, sends fresh inventory/OS logs, marks
  done; deduped while pending; Agent Actions log.
- Agent interval display on Apps/OS Logs (checks in every N min,
  last seen, agent version) from heartbeat agent_status.

## 2026-12-28 — Inbuilt floating confirmation (no browser popups)
- All portal confirmations/alerts/prompts (Apps action + removal
  decision, Wazuh install, new agent token, assign case, copy
  summary, create-case errors) now use KirraWatch's floating
  confirmation window (kwConfirm/kwAlert/kwPrompt, queued, Esc
  cancel, Enter confirm, focus restored). Zero browser
  confirm()/alert()/prompt() calls left in the rendered portal;
  bare alert() is redirected into the portal window as a safety net.

## 2026-12-28 — Custom Dashboard widgets + full-width portal
- 📊 Dashboard tab next to Overview (top nav + floating dock): user
  widgets — status, Action Needed, events/blocked/critical/failed
  logins/open cases, warnings, timeline, categories, devices,
  countries, ports, sources, Essential Eight, weekly summary.
  Edit layout: drag to move, −/+ resize width, ↕ height, × remove,
  add widget, save layout in browser, reset. Live /api/stats data.
- Full width every tab: removed 1180px/980px panel card caps and
  2560px main cap — panels/tables use whole screen, no black space.
  Help topic 29 (Dashboard), demo/docs/screenshot 28 updated.

## 2026-12-28 — Submenus on every tab (incl. Overview + Help)
- Same neat left submenu structure (Settings style) on all menu tabs:
  Overview Summary/Warnings/Activity/Network, Events Search/Export,
  OS Logs Timeline/Weekly/Import, Apps List/Action/Investigate, Cases,
  Agent Actions Log/Weekly, Patching Dry-run/Consent, Report, Threat
  Intel, Integrations, Help topics, Settings. One panel at a time,
  last choice remembered, mobile sideways scroll, floating dock kept.
- Help search filters submenu + opens first match; ? buttons jump to
  topic panel. Cross-links (Action Needed, Investigate, Create Case,
  Apps Action/Investigate) land on the right panel. Demo/docs updated,
  screenshot 27.

## 2026-12-28 — Floating action window (Apps/Patch progress + next steps)
- Any waiting Apps/Patch command (Check update, Update, Uninstall,
  Investigate, Create Case, decision, dry-run, Patch now, revoke) opens
  a floating portal window: progress bar %, step, plain log, result,
  next-step options (Update… / Agent Actions / Cases), minimise (–,
  reopen to check status) and close (×; result stays in Agent Actions).
  Fixes result hiding next to the Apps search box. Demo/docs updated.

## 2026-12-28 — Apps Action menu expanded
- Row Action ▾ now grouped: Investigate app (score reasons, related
  Events/OS Logs counts, duplicates, next steps, copyable summary),
  Create Case (open, deduped), Search Events, Search OS Logs, Copy
  details; Keep / Ignore / Review later; Check update / Update /
  Uninstall (winget); Turn startup on/off + Open location as signed
  allowlisted SAMPLE agent jobs (one-time consent + Confirm-it's-you,
  executor validation, real run refused until named test device).
- Agent reports install location + startup entry name; last winget
  check preserved across inventory re-reports. Demo/docs updated.

## 2026-12-28 — Settings submenu redesign
- Settings: left submenu General / Notifications / Ticketing / Log Forwarder / Security / Log Receiver, one panel at a time (was all cards everywhere), last choice remembered, mobile sideways scroll, floating dock unchanged. Apps text wraps, no right-side cut.

## 2026-12-28 — Apps Action menu: Check update / Update / Uninstall (winget)
- Each Installed Apps row: Action menu. Check update = winget read-only,
  flags older -> newer (sample catalogue in mock). Update/Uninstall only
  with consent (once / always app updates; uninstall one-time only) +
  Confirm-it's-you step-up, signed allowlisted winget job
  (winget_check_update / winget_app_update / winget_app_uninstall),
  no arbitrary shell; unknown winget id blocked with plain-English reason.
- Case auto-create/link + Agent Actions + audit every action; auto-close
  only when verified. SAMPLE mock executor — nothing really changed.

## 2026-12-28 — Agent config ProgramData + tray visible
- Agent setup GUI failed "Permission denied" writing config in Program
  Files; tray icon did not show. Config/state/pause now in
  `%ProgramData%\KirraWatchAgent` (installer creates it users-modify),
  legacy Program Files config read/migrated, task + tray use ProgramData.
- Tray autostart: HKLM Run (was HKCU = admin hive) + common Startup
  shortcut, post-install start checked by default, single-instance,
  errors logged to ProgramData tray log. Setup GUI prefills saved server
  and starts tray after Save.

## 2026-12-28 — Inno upgrade fix

- Agent+Server EXE: `UninstallSilent` guarded by `IsUninstaller` (was: Internal error during Setup upgrade); PrepareToInstall stops running agent/service, config/token/data preserved, no manual uninstall needed.

## 2026-12-28 — WiX MSI build fix (WIX0005)
- Agent MSI failed: `<Condition>` child under Component is not WiX v5
  syntax. Replaced DeleteData component with conditioned uninstall
  CustomAction (config/token deleted only with KIRRA_DELETE_DATA=1).
- Server .wxs comment contained `--`, invalid XML; fixed.
- Kit builder + tests now validate both .wxs (well-formed, no Condition
  child) before zipping.

## 2026-12-28 — BuildKit 0.5.0 standalone fix
- Build kit now standalone: `app.py` + `assets/` at kit root beside `agent/`
  and `windows-server/` (first kit missed `app.py`, server build failed).
  One `Build-All.cmd` builds Agent + Server EXE/MSI; winget auto-installs
  missing dependencies. Server/agent build scripts aligned to 0.5.0.
  `make-build-kit.sh` verifies required paths before zipping.

## 2026-12-28 — Dropdown panel no longer cut short
- Dropdown panel is fixed-position above cards (was clipped by card overflow), full responsive width/height with internal scroll, flips up near screen bottom, status text never wraps. Screenshot 25.

## 2026-12-28 — Grouped searchable dropdowns everywhere
- Grouped searchable dropdowns: device (grouped by OS + reporting/recent/stale), OS category, user/Event ID/channel, Apps status/score, Agent Actions device/action/status and Patching device/platform/scope are searchable comboboxes with counts, an All option, recent/favourite in this browser, and free-text fallback. Options build automatically from live data (`/api/filter-options`) — no manual list to maintain, so new devices/categories appear on their own and long lists stay short by grouping. Screenshot 24.

## 2026-12-28 — Full menu: OS Logs, Apps, Patching visible
- Full menu everywhere: Overview, Events / Hunt, OS Logs, Apps, Cases, Agent Actions, Patching, Report, Threat Intel & Rules, Integrations, Help, Settings — in top nav and floating dock menu. Patching and Agent Actions are their own sections. Mobile nav scrolls sideways so nothing is hidden. Screenshot 23.

## 2026-12-28 — Handled warning turns GREEN (failed-logins fix)
- Handled warnings turn GREEN: closing/resolving a case (matched by category, title, source or device — even older cases with no category saved) turns its warning green '— handled' with case number, leaves Action Needed, and counts new matching events since close without instantly reviving RED. After 24h, if still happening, it reminds again. Reopen brings RED back at once. Events never deleted.
- Case status now records closed_at/closed_by. Regression test T31 exact: 492 failed logins, closed title-only case, new events after close.

## 2026-12-28 — Windows agent tray icon (0.5.0)
- Tray logo/menu status/portal/pause-resume logs/apps/update/restart/
  logs/uninstall, autostart logon, EXE+MSI wiring, upgrade keeps config.
- Linux/macOS tray plan docs/TRAY-PLAN.md. Screenshot 22.

## 2026-12-28 — Action Needed clears + logo home
- Resolved/closed/false-alarm/ignored cases leave Action Needed count/
  list and warnings immediately; Reopen returns them; new matching
  events after resolution return the warning. Events stay searchable.
- KirraWatch logo/title click from anywhere: Overview + scroll to top.
- Screenshot 21, Help/demo/guides updated per docs/UPDATE-SOP.md.

## 2026-12-28 — Apps cleanup + alert decisions + Log Forwarder (built/pushed, not live yet)
- Installed Apps: agent 0.4.0 inventory (Windows/Linux/macOS), portal Apps
  tab scores unused/rubbish with reasons + reclaimable MB, user confirms
  Keep/Ignore/Review later/Remove confirmed — never auto-uninstalls,
  decisions audited/Agent Actions and preserved on re-report.
- Alert decisions: Confirm / False alarm / Ignore-suppress (rule/device/
  category/device+category scope + expiry + reason) / Resolve / Reopen;
  suppressed alerts hidden, events stay searchable; timeline/audit/
  Agent Actions.
- Log Forwarder: receive once (gateway single SIEM destination) and
  fan-out filtered copies to many SIEM/SOC — syslog/CEF/JSON/webhook,
  UDP/TCP/TLS/HTTPS, filters, rate limit, queue+retry, test, encrypted
  webhook secret + step-up, Agent Actions. Gateway API limits documented
  (inventory/health, not full event log).
- Comparison/trial mode docs: existing provider stays, KirraWatch
  parallel via relay/collector tee/SPAN-flow duplicate/API poll
  (limited), side-by-side same-events report, no production disruption
  (docs/COMPARISON-TRIAL.md, Help, demo, guides).
- Screenshot 20, Help topics, guides, demo, description/Features/About
  updated per docs/UPDATE-SOP.md. Deploy pending desktop ACL step.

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
