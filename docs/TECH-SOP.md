# KirraWatch Tech SOP — patching, reboot confirmations, agent actions

> **Sample vs real:** Phase 1 SAMPLE. Portal flow, consent, signed jobs,
> case lifecycle, Action Needed queue and reporting are real code; the
> executor is a **mock** — no real device is patched or rebooted. Real
> enablement requires a named test device, snapshot/backup first, and the
> executor's explicit opt-ins (`agent/patch_executor.py`). Screenshots are
> **SAMPLE screenshots (mock data only)**, LAN sample device
> `KirraWatch Agent — demo-laptop (demo address)`.
>
> Concept, idea and project management — Rasel Mahmud · KirraSyncAU ·
> Essential Eight: patch operating systems + applications (indicative
> evidence, not a formal audit/maturity claim).

## 1. Standard process flow (normalised)

```
Warning → Investigate → Case (auto-create/link) → Consent → Step-up
→ Dry-run → Signed allowlisted job → Verify (re-scan + health)
→ Auto-close (verified)  OR  Reboot pending → Action Needed/popup
→ Reboot confirm (step-up) → Verify → Auto-close
Failure/partial at any step → case stays open, assigned, mitigation noted
```

![Sample screenshot: amber patch warning naming the device agent with Investigate callout](screenshots/01-warning.png)
![Sample screenshot: investigation evidence with device agent label and Patch now callout](screenshots/02-investigate.png)

**Navigation standard (all portal pages):** floating minimised dock
bottom-right — **Menu** (Action Needed first with live count badge,
greyed `Action Needed (0)` at zero; then Overview, Events/Hunt, Cases,
Agent Actions, Report, Threat Intel, Integrations, Settings, Help;
current section highlighted, `aria-current`; close ×/outside/Esc,
keyboard focus returns to Menu button), **Action** button with badge
(both jump to the pending list), **↑ Top** after scroll (smooth,
`prefers-reduced-motion` respected). Safe-area aware on mobile,
semi-transparent until hover/focus, hidden in print/PDF.

**Submenus (every tab):** same neat left submenu structure on all menu tabs — Overview Summary/Warnings/Activity/Network, Events Search/Export, OS Logs Timeline/Weekly/Import, Apps List/Action/Investigate, Cases, Agent Actions Log/Weekly, Patching Dry-run/Consent, Report, Threat Intel, Integrations, Help topics, Settings. One panel at a time, last choice remembered, mobile scrolls sideways, floating dock stays available. Badge count is
the same `/api/action-needed` count as the Overview card and Cases tab —
one source of truth, refreshed every 30s and on tab change.

![Sample screenshot: floating dock navigation standard, menu open with Action Needed (1) first and badge, Overview highlighted](screenshots/12-floating-menu.png)

**Custom Dashboard + full width:** 📊 Dashboard tab (next to Overview, also in floating dock menu) is your own page — widgets for overall status, Action Needed, events/blocked/critical/failed logins/open cases (24h), warnings, timeline, top categories/devices/countries/ports, sources, Essential Eight and weekly summary. ✏ Edit layout: drag widgets to move, −/+ narrower/wider, ↕ taller/shorter, × remove, ＋ Add widget, 💾 Save layout (saved in this browser, restored next visit), ↺ Reset. Portal panels now use the full screen width on every tab — no black space on wide monitors. **Responsive screen adaptation:** every window adapts to screen size — wide monitors stretch charts/tables with no dead gaps (Report/Network health/Essential Eight donut scales, bars take the remaining width), narrow screens stack panels, submenus scroll sideways, top nav scrolls, and tables scroll inside their window instead of compressing columns. Screenshot 30.

**Inbuilt confirmation window:** every confirmation in the portal (app update/uninstall/startup/open-location, removal decision, Wazuh install, new agent token, assign case, copy summary, errors) uses KirraWatch's own floating confirmation window — never the browser confirm/alert/prompt popup. Esc cancels, Enter confirms, focus returns to the button you clicked.

**Rescan machine + agent interval:** Apps and OS Logs tabs have a 🔄 Rescan machine button and show the agent check-in interval (e.g. every 5 min, last seen, agent version). Rescan queues a request; the agent picks it up on its next check-in and sends fresh apps inventory / OS logs, then marks it done — result in Agent Actions. Winget ids now come from the agent's real `winget list` plus a wider name map (Capture One 23, .NET Desktop Runtime, VC++ Redistributable, 7-Zip…); unknown-id uninstall gives a plain-English error with Settings > Apps steps, nothing changed.

**Normalised checklist template — every patch job**

- [ ] Warning triaged: device agent named `KirraWatch Agent — hostname (IP)`, blocked vs allowed, severity
- [ ] Investigate evidence checked (devices, timeline, packages/CVE)
- [ ] One open patch case per device (auto-created/linked, no duplicates)
- [ ] Consent scope recorded (once / always_security / always_all), ask-reboot on, window noted
- [ ] Step-up verified via ladder (passkey > password+TOTP > full credential re-entry), method audited, 5-min elevation
- [ ] Dry-run package list reviewed and recorded in case
- [ ] Signed allowlisted job issued (expiry/nonce), result logged
- [ ] Re-scan = 0 security pending; device healthy/reporting
- [ ] Reboot confirmed separately if required; verify again after
- [ ] Auto-close only if all guards pass; otherwise owner + next step + due date

### Windows patching + desktop build (0.2.0)

- Scopes: `security`/`all` = Windows Update KBs; `apps` = winget app
  updates, **separate consent** (`always_apps`); `always_all` does not
  cover apps. Signed allowlisted actions only
  (`windows_security_update`, `windows_all_update`, `winget_app_update`);
  KB/winget ids validated; fixed built-in update script — **no arbitrary
  PowerShell/shell from the portal**. SYSTEM executor task split from
  reporter task; mock/sample until named test device enables real.
- Dry-run: KB/title/size/reboot + **disk precheck** (download + 2 GB
  headroom; warn <15 GB free, block below required — HomeHUB C: lesson)
  + restore-point note. Failure = plain English, case stays open,
  Agent Actions/weekly record platform, updates, disk, restore point.
- Build on desktop: `agent\windows-installer\Build-KirraWatchAgent.cmd`
  (one command; winget deps Python/Inno/.NET/WiX 5.0.2 pinned; verifies
  EXE+MSI sizes/SHA256). See `agent/windows-installer/README-BUILD-WINDOWS.md`.
  Upgrade preserves config/token; uninstall asks optional data delete
  (MSI: `KIRRA_DELETE_DATA=1`). Unsigned: SmartScreen More info → Run anyway.

![Sample screenshot: Windows patch SOP dry-run KB/size/reboot with disk precheck and restore point](screenshots/13-windows-patch.png)
![Sample screenshot: one-command desktop build EXE+MSI outputs verified with SHA256](screenshots/14-build-windows.png)

## 2. Roles (RACI)

| Activity | End user | Tech/admin | Device owner | KirraWatch Agent (device) |
|---|---|---|---|---|
| Read warning / Investigate | I | R/A | C | I (reports evidence) |
| Grant/change/revoke consent | C | R/A | A (shared device) | I |
| Step-up confirmation | — | R/A | — | — |
| Dry-run review | I | R/A | C | R (package list) |
| Execute signed job | — | A | I | R |
| Reboot decision | C | R/A | A (timing) | I |
| Failure/rollback handling | I | R/A | C | R (logs/history) |
| Weekly Agent Actions review | I | R/A | I | — |
| Onboard / de-enrol device | C | R/A | A | R/I |

R = responsible, A = accountable, C = consulted, I = informed.

## 3. Consent policy

- Per-device consent; smallest scope that fits. Default recommendation:
  `always_security` + ask-before-reboot. `once` for first test/shared
  devices; `always_all` only with tested backup/snapshot.
- Enabling/changing consent requires step-up. **No separate master password** — Confirm-it's-you fallback ladder:
  1. passkey/WebAuthn if enrolled (signed challenge, purpose `stepup`);
  2. password + TOTP if TOTP on (passkey-only accounts cannot fall back to
     password alone);
  3. neither enrolled: re-enter full login credentials (username
     case-insensitive, password case-sensitive) with warning + prompt to
     enrol TOTP/passkey.
- Lockout/rate-limit identical to login: 5 failures / 15 minutes per client
  + canonical username (passkey failures count too). Elevation token:
  5 minutes, bound to account, records method. Audit `patch.stepup.ok/failed`
  with `method=passkey|password_totp|credentials_fallback`; consent/reboot
  audit lines carry the method.
- **Admin policy `Require MFA for privileged actions`**
  (`security.require_mfa_privileged`, Settings → Security; default OFF in
  sample, **ON recommended**): when on and no MFA enrolled, always-consent
  enable/change, Reboot now and patch-key revoke are blocked (403, audit
  `patch.mfa_policy.blocked`) until TOTP/passkey enrolled. One-time patch
  (once-consent + run) still allowed via credential re-entry. Policy change
  itself requires step-up (passkey elevation accepted).
- Re-confirm every 90 days; expired consent blocks jobs (logged blocked).
- Revoke anytime (Auto-patch card); revocation is audit + Agent Actions logged.
- Once-consent is consumed by the first run, success or failure path recorded.
- Maintenance window is recorded with consent; schedule real runs inside it.

![Sample screenshot: consent choices once/always per device agent with ask-before-reboot](screenshots/03-patch-consent.png)
![Sample screenshot: Confirm it's you step-up dialog, masked fields](screenshots/04-confirm-its-you.png)
![Sample screenshot: no-MFA fallback — full credential re-entry, setup warning, Require MFA policy note](screenshots/11-no-mfa-fallback.png)
![Sample screenshot: dry-run exact package list before confirm](screenshots/05-dry-run.png)

## 4. Security controls (non-negotiable)

- **Split privilege:** reporter low-privilege; patch executor is the only
  privileged part.
- **Signed allowlisted jobs only:** HMAC-SHA256, per-device derived key
  (master + device + key version), expiry 15 min, nonce replay guard.
  Allowlist: `apt_security_update`, `apt_all_update`, `reboot_device`
  (separate job, no packages). **No arbitrary shell/scripts/commands**
  from the portal — a compromised portal cannot become fleet RCE.
- **Reboot never bundled** with patching; separate signed job + step-up.
- **Per-device key revoke/rotate:** Auto-patch key revoke invalidates old
  jobs; re-pair before further patching. Rotate on staff change/compromise.
- Step-up elevation 5 minutes; generic login failures; username
  case-insensitive, password case-sensitive; TOTP/passkey supported.
- LAN-only, no port forwarding; agent token never in chat/email/screenshots.
- Every action audit-logged + Agent Actions log (plain + detail).

## 5. Case lifecycle and auto-close guards

Patch start auto-creates or links the one open patch/vulnerability case for
the device; checklist is the normalised template in §1. Auto-close requires
**all** guards verified:

1. Patch success
2. Re-scan pending = 0 security updates
3. No reboot waiting
4. Device healthy and reporting

Closed-by is recorded as `KirraWatch Agent — hostname (IP) (verified)` in
case, audit, Agent Actions and weekly report. Any blocker (including
unknown re-scan/health) keeps the case open/`waiting_reboot`, assigned,
with the blocker written in plain English. Never hand-close to clear the
list without recording resolution + verification.

![Sample screenshot: patch case checklist, waiting_reboot, reboot/health/close unticked](screenshots/06-case-checklist.png)

## 6. Reboot windows and escalation by age

Reboot-required jobs enter **Action Needed** (Overview + Cases + nav badge)
and pop up for the logged-in user. Choices: Reboot now (step-up),
Snooze 1h, Tonight (22:00 local), Later (popup quiet 24h), Open Case.
Snoozed items remain listed; age keeps counting and appears in weekly report.

| Age waiting | Escalation |
|---|---|
| < 4 hours | Normal queue; confirm at next safe window |
| 4–24 hours | Tech reviews; agree window with device owner same day |
| 1–3 days | Escalate to owner/manager; case due date set; daily check |
| > 3 days | Treat as patching exception: risk note in case, weekly report highlight, consider isolating device until rebooted |

Never force-reboot a user device without owner agreement except under a
pre-agreed maintenance-window policy recorded in consent.

![Sample screenshot: reboot confirmation popup with Reboot now/Snooze/Tonight/Later/Open Case](screenshots/08-reboot-popup.png)
![Sample screenshot: Action Needed persistent list with waiting age and badge](screenshots/09-action-needed.png)

## 7. Failure and rollback handling

- Failure/partial: case stays open assigned to the operator; Agent Actions
  records error + mitigation; do not retry blindly.
- First checks: device online, disk space, package-manager locks, held
  packages, apt history (`/var/log/apt/history.log` on real devices),
  service health after partial upgrade.
- Rollback: sample needs none. Real runs rely on **snapshot/backup taken
  before** + apt package history; KirraWatch does **not** promise automatic
  rollback. Restore snapshot if boot/service broken; record in case.
- Re-scan still pending: new/remaining updates get a follow-up job under
  existing consent or a new consent decision; case remains open.
- Device not reporting: check agent service/token/server address before
  assuming patch state; health unknown blocks auto-close.

## 8. Audit and weekly review

Weekly (normalised checklist):

- [ ] Agent Actions log filtered last 7 days: failures/blocked reviewed
- [ ] Action Needed age reviewed; escalations per §6
- [ ] Auto-closed cases spot-checked (guards + closed-by label)
- [ ] Consent changes/revocations reviewed; 90-day re-confirms due
- [ ] Weekly report/PDF filed; Essential Eight patching evidence noted
- [ ] Key revocations/rotations and de-enrolled devices confirmed

![Sample screenshot: Agent Actions log plain-English headlines per device agent](screenshots/07-agent-actions.png)
![Sample screenshot: weekly report Agent actions section with pending reboot age](screenshots/10-weekly-report.png)

Essential Eight evidence chain per device: warning → consent record →
step-up audit → dry-run packages → signed job → result → re-scan →
reboot decision → verified auto-close. Keep sample-labelled data separate
from real patching evidence once real devices are enabled.

## 9. Onboarding a new device agent (naming standard)

- [ ] Friendly hostname set on device/router first (name users recognise)
- [ ] Agent installed; server URL + existing token (never generate a
      replacement token for a normal install — it breaks installed agents)
- [ ] Portal shows `KirraWatch Agent — hostname (IP)` in sources/assets
- [ ] Heartbeat/inventory/patch-pending evidence received
- [ ] Consent decision recorded with device owner; window agreed
- [ ] First run = dry-run + once-consent on a test window; verify case flow
- [ ] Snapshot/backup confirmed before any real patch enablement

## 10. De-enrol / uninstall

- [ ] Revoke patch consent for the device
- [ ] Revoke/rotate per-device patch key (old jobs no longer verify)
- [ ] Remove agent service/task and config (token file) from device
- [ ] Confirm device stops reporting; note de-enrol in case/Agent Actions
- [ ] Close/annotate open patch cases for the device with reason
- [ ] Uninstall KirraWatch app itself (KirraNAS): complete removal,
      optional data deletion by user choice, clean reinstall must work

## 11. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| Patch blocked: no consent | Consent missing/revoked/expired 90d | Re-confirm consent with step-up |
| Patch blocked: scope | always_security vs all-updates run | Run security scope or change consent deliberately |
| Step-up fails | Wrong credentials / TOTP drift / lockout | Username case-insensitive, password case-sensitive; check phone time; wait out 15-min lockout; recovery code if enrolled |
| Always-consent/Reboot blocked: Require MFA | Policy on, no TOTP/passkey enrolled | Enrol MFA in Settings > Security, or use one-time patch with credential re-entry |
| Dry-run empty | No updates / agent not reporting | Check agent heartbeat, package lists refresh |
| Case not auto-closed | A guard failed (see timeline) | Clear blocker: reboot/re-scan/health, then verify |
| Reboot popup keeps returning | Snooze expired, still pending | Confirm reboot or snooze with owner-agreed window |
| Agent label shows IP only | Hostname unknown | Rename in router/gateway/device; check reverse DNS/agent name |
| Job rejected: signature/expiry/replay | Key rotated, clock skew, replayed job | Issue fresh job; check device time; re-pair if key revoked |
| Device offline after patch | Service/network failure | Console/gateway check, snapshot restore per §7, keep case open |
| Weekly counts look wrong | Sample actions mixed with real | Filter Agent Actions; sample rows are labelled sample |

## 12. Notifications SOP (email / Telegram / webhook)

Standard for all Kirra portals, KirraWatch first. Settings → Notifications.

- [ ] Channel owner + recipients/chat agreed; test send per channel recorded
- [ ] Email: provider preset, STARTTLS 587 (or SSL 465), App Password only
      (Gmail/Microsoft), From address matches account/domain (SPF/DKIM if
      custom domain), recipients reviewed quarterly
- [ ] Telegram: dedicated bot via @BotFather, token in portal only
      (encrypted, masked), chat ID verified by test message
- [ ] Webhook: HTTPS incoming-webhook URL; signing secret set where the
      receiver supports HMAC (`X-KirraWatch-Signature: sha256=...`)
- [ ] WhatsApp: official Business API only when built; never unofficial
      bridges in production (ban/compliance risk)
- [ ] Events ticked deliberately (critical/Action Needed/case/patch/weekly);
      weekly day/time + channels set; send-now test before relying on it
- [ ] Secret change = Confirm-it's-you step-up + audit entry; rotate on
      staff change; secrets never in chat/email/screenshots/logs
- [ ] Queue: retry backoff 1/2/4/8 min, max 5 attempts, dedupe 24h,
      rate-limit 20/channel/hour (deferred, not dropped); failures visible
      in Agent Actions plain + tech — review weekly, fix root cause
- [ ] Weekly report: email PDF attachment, Telegram PDF document,
      webhook summary + portal link; verify first scheduled send arrived

![Sample screenshot: notifications settings with masked secrets and weekly schedule](screenshots/15-notifications.png)

Troubleshooting: email login failed = App Password/SMTP AUTH; Telegram
401 = bot token, chat not found = message bot first / wrong chat ID;
webhook non-2xx = receiver URL/payload rules; nothing arrives = channel
off, event unticked, or queue rate-limited (Agent Actions says which).


## 13. Universal log ingestion SOP (any firewall/router/server)

Headline function: monitor any firewall, router or server log in plain
English. Brand parsers are internal auto-detect only; never present a
brand list as the product scope.

Receivers (LAN only, never port-forward):

| Receiver | Port | Formats |
|---|---|---|
| Syslog UDP+TCP | 5514 | RFC3164, RFC5424, octet-counted TCP; CEF, LEEF, key=value, JSON, XML, CSV |
| NetFlow/IPFIX UDP | 2055 | v5, v9, IPFIX v10 (template-based, 15s aggregation) |
| sFlow UDP | 6343 | v5 flow samples (sampled estimates, 15s aggregation) |
| SNMP traps UDP | 1162 | v1/v2c trap/inform; community string never stored |
| API/webhook/file | 8767/9443 | `POST /api/ingest`, `/api/ingest/file` — JSON/NDJSON/CSV/XML/plain + `X-KirraWatch-Token` |

Normalised schema: device, user, source/destination IP+port, action,
category (firewall/DNS/DHCP/VPN/RADIUS/web/email/endpoint/intrusion/
vulnerability/file-integrity/flow/device), severity, format, plain-English
explanation, original raw. Unknown = stored raw + searchable, never dropped.

Onboarding checklist:

- [ ] Sender identified (device, owner, expected log categories, volume)
- [ ] `ingestion.allowed_sources` includes the sender IP/CIDR (recommended);
      rate limit reviewed for noisy senders
- [ ] Test event sent; Overview source card shows recent last-received with
      generic source label; Events/Hunt finds device/user/category/format
- [ ] Investigate + Create Case checked on a sample event from the source
- [ ] Retention/privacy reviewed (usernames, DNS, email metadata); access
      limited to admins; receiver ports confirmed not port-forwarded
- [ ] API token set (`ingestion.api_token`) before API/file import use;
      rotate on staff change; never in chat/screenshots
- [ ] Weekly: unknown-format volume reviewed; add parser pack if a new
      format is frequent; spot-check category/severity accuracy

Troubleshooting: nothing arrives = sender IP/port/protocol, allowlist,
rate limit, host firewall; arrives as unknown = search raw text, capture a
redacted sample line for a parser; flow bytes look estimated = sFlow/NetFlow
sampling; trap missing detail = sender MIB/varbinds, check raw OID pairs.
Honest limits: SNMP is trap-receive only (no polling/MIB walks yet);
cloud/SaaS logs arrive via API/webhook/file import, no native cloud
connectors yet; syslog TLS is planned, use LAN + allowlist meanwhile.

![Sample screenshot: universal log receiver ports/formats and normalised schema](screenshots/16-universal-logs.png)

## 14. OS Logs + ticketing SOP

![Sample screenshot: OS Logs + ticketing](../docs/screenshots/17-os-logs.png)

- Capture: Windows `Get-WinEvent` per channel (Security/System/Application/
  Setup/PowerShell/Defender/Firewall/RDP/TaskScheduler/WindowsUpdate),
  RecordId bookmark per channel; Linux journald JSON cursor bookmark
  (auth.log offset fallback); macOS `log show --style ndjson` predicate
  (auth/install/network/sshd/sudo/errors), Apple redaction kept visible.
- Transport: `POST /api/agent/os-logs` with agent token; server dedupes by
  device+channel+record id; agent offline queue capped 1000, per-cycle cap
  `os_logs_max_events` (default 200), privacy scrub of password/token values
  on agent and server. Never put secrets in OS log messages.
- Mobile: Android bugreport/logcat and iOS sysdiagnose/logarchive
  text/ndjson import via OS Logs → Import (`POST /api/os-logs/import`,
  admin session, audit-logged). Label import/health only — no live claim.
- Triage: OS Logs filter OS/device/category → Investigate → Create Case.
  Weekly OS summary reviewed with Agent Actions; serious (severity 8+)
  rows get a Case owner same day.
- Ticketing: Settings → Ticketing; email reuses Notifications SMTP
  (App Password, encrypted), webhook HMAC-signed like notifications.
  Events job_complete/case_created/case_closed/critical/weekly_logs;
  templates `{event} {case} {device} {plain} {tech} {portal} {severity}`;
  attach none/PDF/CSV; weekly schedule user-managed. Queue retry/backoff,
  dedupe, rate-limit; verify sends in Agent Actions, test after any
  recipient/template/SMTP change.
- Deploy state honesty: built/pushed ≠ live. State live version only after
  deploy + HTTPS login + OS Logs row + ticketing test verified.

## 15. ISO + shell branding SOP

![Sample screenshot: ISO first-boot shell banner](../docs/screenshots/18-iso-first-boot.png)

- Build only on Debian live-build host, amd64 first; record SHA256;
  `iso/vm-test.sh` checklist must pass before any release claim.
  Built/pushed scaffold ≠ ISO exists ≠ live.
- Shell branding standard (KirraNAS style): banner script shows logo,
  name, version, hostname, portal IP, ports, first-open steps; installed
  as MOTD + issue + profile.d + first-boot tty. No secrets in banner.
- Optional apps default off in `iso/apps.conf`; enabling one is a user
  choice recorded in the change note. i386 = KirraWatch-only lite.

## 16. Windows native installer SOP (sample)

![Sample screenshot: Windows GUI installer wizard](../docs/screenshots/19-windows-server-installer.png)

- Native service first: `KirraWatchServer` (auto-start, failure restart),
  program `C:\Program Files\KirraWatch`, data
  `C:\ProgramData\KirraWatch` (config/db/tls/backups; upgrade preserves,
  uninstall delete-data only on Yes / `KIRRA_DELETE_DATA=1` / `/DELETEDATA=1`).
- Firewall rules LocalSubnet + private/domain only:
  8767/9443 TCP, 5514 UDP+TCP, 2055/6343/1162 UDP. Never port-forward.
- HTTPS needs OpenSSL on the PC; without it HTTP LAN-only + wizard note
  (`winget install ShiningLight.OpenSSL.Light`, enable tls, restart).
- Build: `windows-server/Build-KirraWatchServer.cmd` on Windows desktop
  (winget deps, WiX 5.0.2 pinned), verify EXE+MSI size/SHA256, test
  install/upgrade/uninstall + syslog event on a test PC/VM before release.
  Unsigned sample: SmartScreen warning documented, signing optional.
- WSL route optional advanced (`--wsl-plan`): install/reboot/import/
  portproxy/autostart documented; UDP into WSL2 unreliable — not default.
- Honest state: sample/mock tested off-Windows; built/pushed ≠ released
  until desktop build + Windows test pass.

## 17. Installed Apps inventory, alert disposition, Log Forwarder SOP

![Sample screenshot: Apps suggestions, alert decisions, Log Forwarder](../docs/screenshots/20-apps-alerts-forwarder.png)

- Apps: agent 0.4.0 `collect_installed_apps` (Windows uninstall registry
  HKLM/HKCU + WOW6432, Linux dpkg/rpm/pacman, macOS /Applications;
  start-up from Run/Startup, autostart .desktop, LaunchAgents; last-used
  only where OS provides it — blank = unknown, never invented). Daily in
  heartbeat (`apps_inventory_enabled`, state-throttled) or `--apps-once`;
  `POST /api/agent/apps` (agent token) / heartbeat `installed_apps`.
  Scoring `app_suggestion`: last-used age, size, start-up, duplicate
  name/version, rubbish-name pattern, unknown publisher/version.
  **No auto-uninstall anywhere** — status Keep/Ignore/Review later/
  Remove confirmed is a human decision, audited + Agent Actions,
  preserved across re-reports (upsert keeps status). Pre-image process:
  review score>=50, confirm, uninstall in OS, restart, re-inventory,
  record reclaimable MB before/after in the change note.
- Alert disposition: `POST /api/alerts/disposition`
  confirm/false_alarm/ignore/suppress/resolve/close/reopen. Suppression
  scope rule|device|category|device_category (explicit fields only —
  empty scope matches nothing), expiry 1-365 days (default 30), reason
  required by process. `compute_alerts` filters suppressed alerts;
  events/cases are never deleted. Case timeline + audit_log +
  Agent Actions record actor/scope/expiry. Review active suppressions
  weekly (`GET /api/alerts/suppressions`); remove stale rules.
  Action Needed/warnings: `pending_actions` excludes jobs whose case
  is resolved/closed/false_alarm/ignored; `plain_summary` filters
  warnings via `warning_handled` (suppression or handled case with no
  newer matching events). Reopen/new events restore. Logo/title header
  button `goHome()` = Overview + scroll top (reduced-motion aware).
  False alarm example: expected endpoint-manager login — scope
  device+category, short expiry, reason names the expected user/device.
- Log Forwarder: gateway single SIEM destination -> KirraWatch syslog
  5514 / flow 2055 (receive once). `Store.add` -> `LogForwarder.enqueue`
  queues one copy per matching destination (`forward_queue`), background
  drain + housekeeping `process_forward_queue`: formats syslog/CEF/
  JSON/webhook, protocols UDP/TCP/TLS/HTTPS, filters min_severity/
  categories/vendors/actions, per-destination rate_per_minute (deferred,
  not dropped), retry 1/2/4/8m max 5, test per destination, queue/last
  status in settings, outcomes in Agent Actions. Webhook secret
  encrypted (notifications master key), masked in API, step-up to
  change, HMAC `X-KirraWatch-Signature`. Legacy single Wazuh CEF forward
  still honoured alongside fan-out. Destinations LAN/VPN or TLS/HTTPS
  only; never port-forward KirraWatch receivers.
- Gateway API honesty: vendor APIs typically expose device/client
  inventory, names, firmware and health — not the complete security
  event log (Wi-Fi/auth/firewall/IPS outcomes are push syslog/CEF).
  Use API polling for enrichment only; do not promise event completeness
  from API alone. Document per-site: receiver ports, destination list,
  filters, test evidence, queue depth, suppression register.
- Deploy state honesty: built/pushed != live. Verify after deploy:
  Apps row + decision, suppression hides alert, forwarder test arrives
  in each destination SIEM, Agent Actions shows all three.

**Action menu (28 Dec 2026):** each Apps row has **Action ▾ — Investigate app (score reasons, related Events/OS Logs, next steps), Create Case, Search Events, Search OS Logs, Copy details, Keep / Ignore / Review later, Check update (winget read-only, older → newer), Update/Uninstall, Turn startup on/off and Open location — device actions only with consent (Update: once or always app updates; Uninstall/startup/open-location: one-time only) + Confirm-it's-you, signed allowlisted agent job, no arbitrary shell, unknown winget id/location blocked plainly, Case + Agent Actions (SAMPLE mock executor — nothing really changes yet). Agent reports install location + startup entry name (update agent + re-run inventory to fill them).

## 18. Comparison / trial mode SOP (existing provider stays)

- Feed choice recorded in change note: A relay in the middle (gateway
  single destination -> KirraWatch 5514/2055 -> Log Forwarder copy to
  provider syslog/CEF/JSON/webhook; validate provider parsing/rules on
  forwarded format before trial; rollback = gateway destination back
  direct; monitor forward queue/Agent Actions), B provider collector
  tee (second output to KirraWatch, production untouched), C SPAN/flow
  duplicate (passive; flow metadata only, sFlow sampled, SPAN drop
  risk), D API poll (inventory/client/health enrichment only — never
  claim event parity from API alone).
- Trial guardrails: read-only, no firewall/blocking/auto-patch change
  from KirraWatch, LAN-only receivers + allowed_sources, retention and
  data-deletion on exit agreed, secrets portal-only encrypted/masked.
- Side-by-side evidence (same events/window, 2-4 weeks): counts by
  category/device/severity both sides with gaps/duplicates explained,
  ingestion lag test, timed investigation tasks (device/user,
  blocked/allowed why, evidence, Create Case, false-alarm disposition),
  false-alarm count + suppression register, weekly report manager
  review, Agent Actions/Essential Eight, admin effort/cost. Scorecard
  and success criteria agreed before start: docs/COMPARISON-TRIAL.md.
- Exit: provider only (remove tee/relay, delete trial data), both
  (plain-English layer + provider depth), or migrate with forwarder
  already proven. Record decision + evidence in the change note.

**Handled warnings turn GREEN:** Handled warnings turn GREEN: closing/resolving a case (matched by category, title, source or device — even older cases with no category saved) turns its warning green '— handled' with case number, leaves Action Needed, and counts new matching events since close without instantly reviving RED. After 24h, if still happening, it reminds again. Reopen brings RED back at once. Events never deleted.

**Full menu everywhere:** Full menu everywhere: Overview, Events / Hunt, OS Logs, Apps, Cases, Agent Actions, Patching, Report, Threat Intel & Rules, Integrations, Help, Settings — in top nav and floating dock menu. Patching and Agent Actions are their own sections. Mobile nav scrolls sideways so nothing is hidden.

**Themes (Kirra standard, all repos):** Theme picker in the top header — 🟣 **Purple** (default), ⚪ **White**, ◻ **Kirra** clean light with purple accent, 🌙 **Midnight**, 🌊 **Ocean**. Applies immediately to every window (cards, tables, submenus, dock, floating windows), is saved in this browser (`kirrawatch-theme`) and applied before first paint on the next visit. Same five themes and picker in every Kirra portal/app and live demo, so users get the same choice everywhere. Screenshot 31 (`docs/screenshots/31-themes.png`).

**Floating action window:** Any Apps/Patch command that makes you wait (Check update, Update, Uninstall, Investigate, Create Case, decision, dry-run, Patch now, revoke) opens a floating portal window: progress bar %, current step, plain log, result, and next-step options (e.g. Update… after a check, Agent Actions, Cases). Minimise (–) keeps a small header to reopen and check status; Close (×) dismisses — result stays in Agent Actions.

**Grouped searchable dropdowns:** Grouped searchable dropdowns: device (grouped by OS + reporting/recent/stale), OS category, user/Event ID/channel, Apps status/score, Agent Actions device/action/status and Patching device/platform/scope are searchable comboboxes with counts, an All option, recent/favourite in this browser, and free-text fallback. Options build automatically from live data (`/api/filter-options`) — no manual list to maintain, so new devices/categories appear on their own and long lists stay short by grouping.

Settings UI: left submenu (General/Notifications/Ticketing/Forwarder/Security/Receiver), one panel visible, last choice remembered in browser. Verify after deploy.

**Report at a glance:** Report tab opens with a visual summary — status, big KPI numbers (events/blocked/allowed/serious/failed logins/open cases/Essential Eight/warnings), donut chart for action mix and Essential Eight, bar charts for weekly totals and top categories, Network Health chart, and all 8 Essential Eight controls expanded with evidence bars (evidence seen, not a maturity score; evidence/gap/action/source each). **Open detailed report (new tab)** and **Open PDF (new tab)** show the full formatted report (warnings, evidence, devices, Network Health, Agent Actions, Essential Eight); **Download PDF** saves it. Screenshot 29 (sample).

**Events table:** fixed compressed columns — table has a minimum width with horizontal scroll on narrow screens; Time, Action, Source/Dest IP and Port stay on one line (monospace IPs), Category/Message keep readable minimum widths, Create Case button never wraps. Same for Investigate evidence table.

**Integrations — KirraWatch main settings first:** Integrations opens on ⭐ KirraWatch — main settings: live status, agent token (show/copy/hide, generate new), receiver ports table (portal 8767, HTTPS 9443, syslog 5514 UDP+TCP, NetFlow/IPFIX 2055, sFlow 6343, SNMP traps 1162, API/webhook/file import, KirraWatch Agent) with per-receiver status and agents reporting. Wazuh and other integrations follow in the submenu as optional add-ons.


## Hostname + health check (0.5.3)

- Portal name is `kirrawatch.local` (`tls.hostname`): SANs always include
  it + `localhost` + `kirrawatch` + current LAN IPs; if the hostname/IP
  set changes, the server cert regenerates under the same CA on next
  start/`ensure_tls` (clients that trusted the CA stay trusted).
- Resolve order: mDNS (avahi-daemon installed/enabled by `install.sh`
  when available) → router/local DNS entry `kirrawatch.local` → server IP
  → per-client hosts entry. The installer also writes the server's own
  `/etc/hosts`. Verify from a client: name resolves, then
  `https://kirrawatch.local:9443/` loads with no name-mismatch warning.
- Login/passkey: use the hostname over HTTPS; browsers reject passkeys
  on IP addresses. Trust the CA (`/kirrawatch-ca.crt`) once per device
  and check the SHA-256 fingerprint in Settings → Security first.
- Health probe (KirraNAS/monitoring): `GET http://<host>:8767/health`
  (also HTTPS 9443) returns public JSON `status/version/uptime_seconds/
  checks`, 200 ok / 503 not ok, no login/secrets/log data;
  `HEAD /health` for status-only probes. Alert on non-200 or a version
  that does not match the deployed `VERSION`.
- Hostname column (0.5.3, `49bfe52`): Events/Hunt, investigation
  devices/destinations/evidence/related, dashboard devices, Cases,
  Agent Actions and weekly report HTML/PDF/TXT show separate Hostname
  and IP address columns (dest hostname/IP too); CSV export adds
  hostname/ip_address/src_host/dst_hostname/dst_ip_address. Resolution
  order: manual alias → agent-reported name → LAN reverse DNS/mDNS
  (LAN addresses only); plain Unknown fallback, never invented.
  Search by hostname or IP; Events Hostname/IP headers sort. Verify
  after deploy: a known agent shows its real hostname beside its IP,
  and an unknown external destination shows Unknown.

## Kirra docs/GitHub standard (Rasel, 30 Dec 2026)

Applies to KirraWatch and every Kirra app repo:

- **Screenshots as much as possible** — real demo UI captures (demo/
  sample data, labelled SAMPLE where mock), stored as SVG-wrapped PNG
  (`docs/screenshots/<name>.svg`, PNG embedded base64) so they render
  anywhere. **Never** live private hostnames, LAN IPs, tokens,
  passwords or credentials in a screenshot — demo devices
  (`demo-*`), documentation addresses and masked secrets only. Check
  every capture visually before committing; if a capture shows a real
  address, retake it in demo mode, do not publish it.
- **Header pattern** — small app icon (96px) + app name, same as
  KirraNAS/KirraWatch; no big app-logo hero image.
- **Installation section, same pattern everywhere** — one table +
  steps for Native / Docker / LXC / Windows EXE+MSI (server and agent
  where both exist), each with install, first-run setup wizard, agent
  token panel, update (in place, config/data/token preserved) and
  uninstall (data kept by default, delete-data explicit), with
  screenshots at each stage. State honest limits (e.g. installer
  source merged but EXE/MSI not yet built/tested on real Windows).
- **Token panel standard** — always visible in the app's main
  settings: Agent URL filled, "use existing token" warning, admin
  password reveal + Show existing + Copy + Hide, auto-hide 60s,
  Generate NEW replaces existing (rotation only).
- **Credit** — founder/concept/project management Rasel Mahmud;
  developers Ashi + Arizrah; contact KirraSyncAU@gmail.com; MIT.
- Verify before pushing: head SHA checked, docs read back from GitHub
  after push, no release published without Rasel's word.
