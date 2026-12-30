# KirraWatch End-User Guide — warnings, patching, reboot confirmations

> **Sample vs real:** Auto-patch is **Phase 1 SAMPLE** — consent, dry-run,
> signed-job and reboot flows run with a mock executor and **patch/reboot
> nothing on any real device**. Real patching starts only on a named test
> device the owner picks. Every screenshot below is a **SAMPLE screenshot
> (mock data only)**; the device shown is the LAN sample name
> `KirraWatch Agent — ashi-VM-mint (192.168.11.9)`.
>
> Concept, idea and project management — Rasel Mahmud · KirraSyncAU

## Getting around — floating menu (bottom-right)

Wherever you are on the page, a small floating dock stays bottom-right:

- **☰ Menu** — opens every section from anywhere: **Action Needed first**
  (with its waiting count), then Overview, Events / Hunt, Cases,
  Agent Actions, Report, Integrations, Settings, Help. The section you
  are in is highlighted. Close with **×**, tapping outside, or **Esc**.
- **⚠ Action [count]** — jumps straight to the Action Needed pending
  list. When nothing is waiting it is greyed and the menu shows
  **Action Needed (0)** — still there so you can always find it.
- **↑ Top** — appears after you scroll down; tap to return to the top.

![Sample screenshot: floating dock bottom-right with menu open, Action Needed (1) first with red count badge, Overview highlighted, Action/Top/Menu dock buttons, numbered callouts](screenshots/12-floating-menu.png)

## 1. What the warnings mean

KirraWatch explains findings in plain English. Traffic light first:

- **Green — all good:** nothing needs your action.
- **Amber — please review:** not an emergency; read it when you have time.
- **Red — action needed now:** check the named device first.

Words you will see:

- **Blocked** = the firewall stopped it. Blocked is good; it did not get through.
- **Allowed** = let through. Normal apps are allowed; *serious + allowed* = check now.
- **CVE / vulnerability** = a known security hole in software. Patch that app/device soon.
- **Agent name** always says *which* device: `KirraWatch Agent — hostname (IP)`,
  never a bare "agent", so you can tell devices apart at a glance.

![Sample screenshot: amber patch warning naming KirraWatch Agent — ashi-VM-mint (192.168.11.9), with numbered callouts to read the warning then click Investigate](screenshots/01-warning.png)

**Normalised checklist — reading a warning**

- [ ] Which device agent is named? Do I recognise it?
- [ ] Blocked (stopped, good) or allowed (got through, check first)?
- [ ] What is the suggested action?
- [ ] Click **Investigate** — do not hunt through raw logs manually.

## 2. Investigate before you act

Investigate shows devices (agent named by device, IP underneath), destinations,
ports in plain words, timeline, related activity and the latest evidence events.

![Sample screenshot: investigation view with device agent label, evidence, Create Case and Patch now buttons, numbered callouts](screenshots/02-investigate.png)

- **Create Case from this** — a human must follow up (owner, notes, checklist).
- **Patch now (sample)** — the finding is missing updates and you are ready to consent.
- **Open in Events / Hunt** — you want the full raw logs.

## 3. Patch now — consent choices (once vs always)

Consent is **per device**, revocable anytime, and must be re-confirmed every
90 days. Choose the smallest consent that fits:

| Choice | Meaning | Choose when |
|---|---|---|
| Patch this once | One job only; consent is consumed | First test, shared/family device, unsure |
| Always security updates | Security fixes only, ongoing | Normal home/office device (recommended default) |
| Always all updates | Every update, ongoing | Device you fully control and keep backed up |
| Ask before reboot | Reboot always needs separate confirmation | Leave **on** (default) |

![Sample screenshot: Patch now consent card for KirraWatch Agent — ashi-VM-mint with once/always choices and ask-before-reboot ticked](screenshots/03-patch-consent.png)

### Windows devices (HomeHUB)

Same flow, Windows words: dry-run shows **KB number, title, size and
reboot need** for Windows Update; **app updates (winget)** are a separate
consent. A **disk-space precheck** warns when C: is low (HomeHUB sample:
7.2 GB free) and **blocks** below the limit — free space or a bigger
drive first. A **restore point** is created before real patching where
System Protection is on. Reboot still waits in Action Needed for your
separate confirmation. Sample only: nothing is patched yet.

![Sample screenshot: Windows KB dry-run for KirraWatch Agent — HomeHUB with disk precheck low-space warning, restore point note, numbered callouts](screenshots/13-windows-patch.png)

## 4. Confirm it's you

Privileged tasks (patch, always-consent, reboot) ask you to confirm it's
you. There is **no separate master password** — KirraWatch uses this ladder:

1. **Passkey enrolled?** Press **Confirm with passkey** (fingerprint/face/PIN
   on your device).
2. **TOTP (authenticator) on?** Enter your account password + 6-digit code.
3. **Neither set up yet?** Re-enter your **full login credentials** — type
   your username (not case-sensitive: `Rasel` = `rasel`) and password
   (case-sensitive). A warning asks you to set up TOTP or a passkey in
   **Settings → Security**; please do — it is strongly recommended before
   enabling always-consent or rebooting devices.

Failed confirmations lock out **the same as login** (5 failures in
15 minutes). Confirmation unlocks privileged actions for 5 minutes, and the
audit log records **which method** you used.

**Admin policy — Require MFA for privileged actions** (Settings → Security;
recommended **ON**, sample default OFF): when on and no TOTP/passkey is
enrolled, **always-consent and Reboot now are blocked** until MFA is set up.
A **one-time patch** still works by re-entering your login credentials.

![Sample screenshot: Confirm it's you dialog with masked password and authenticator fields, numbered callouts](screenshots/04-confirm-its-you.png)

![Sample screenshot: no TOTP/passkey fallback — warning, re-enter username (not case-sensitive) and masked password, set up MFA prompt](screenshots/11-no-mfa-fallback.png)

**What never to approve**

- A confirmation popup you did **not** start yourself.
- A device name/IP you do not recognise.
- A package list with software you never installed.
- Anyone asking for your password, authenticator code or agent token by
  chat/email/phone — KirraWatch never needs them shared.
- "Always all updates" on a device with no backup/snapshot.

## 5. Dry-run — exact packages first

Before patching, KirraWatch shows the **exact package list** from a dry-run
simulation. A dry-run changes nothing. If a kernel (`linux-image…`) is listed,
a reboot will be needed afterwards — separately confirmed, never automatic.

![Sample screenshot: dry-run exact package list openssl, linux-image-generic, curl for the named device agent](screenshots/05-dry-run.png)

## 6. Cases — the patch checklist

Starting a patch **auto-creates or links the one open patch case** for that
device (no duplicates). The normalised checklist ticks as the agent works:

1. Consent confirmed for this device
2. Dry-run packages checked
3. Patching completed by the device agent
4. Re-scan verified: 0 security updates pending
5. Reboot completed if required (separate confirmation)
6. Device healthy and reporting after patching
7. Close only when verified; reopen if updates return

The case **auto-closes only when every guard passes**: patch succeeded +
re-scan 0 pending + no reboot waiting + device healthy/reporting. It records
`Closed by KirraWatch Agent — hostname (IP) (verified)`. Any failure,
partial result or waiting reboot keeps the case open, assigned, with plain
next steps.

![Sample screenshot: patch case checklist with consent/dry-run/patching/re-scan ticked and reboot/health/close unticked, status waiting_reboot](screenshots/06-case-checklist.png)

## 7. Agent Actions log — what did agents do?

Cases tab → **Agent Actions log**: every patch, consent change, reboot
decision, blocked/failed action and auto-closed case. Plain-English headline
first (agent named by device); expand for job, consent, who confirmed,
packages, result, reboot and case. Filter by device/action/status/date.

![Sample screenshot: Agent Actions log with plain-English headlines naming the device agent and expandable detail](screenshots/07-agent-actions.png)

## 8. Reboot popup — your choices

If a reboot is needed, a popup names the device agent, why, waiting time,
packages and case. Nothing reboots until a logged-in user confirms.

![Sample screenshot: reboot confirmation popup naming KirraWatch Agent — ashi-VM-mint with Reboot now, Snooze 1h, Tonight, Later and Open Case buttons](screenshots/08-reboot-popup.png)

| Choice | What happens |
|---|---|
| Reboot now | Needs **Confirm it's you**; then verify healthy + re-scan, case auto-closes |
| Snooze 1h | Popup returns in 1 hour; stays in Action Needed, case open |
| Tonight | Popup returns 10pm tonight; stays in Action Needed, case open |
| Later | Popup quiet for 24h; stays in Action Needed, case open |
| Open Case | See checklist/evidence before deciding |

## 9. Action Needed list

Reboot confirmations also wait in the persistent **Action Needed** list on
Overview and Cases, with a red badge count on the Cases tab. Snoozed items
stay listed and their **age keeps counting** until resolved.

![Sample screenshot: Action Needed list showing one reboot confirmation waiting with age, device agent name and Confirm/Open Case buttons](screenshots/09-action-needed.png)

**Normalised checklist — clearing Action Needed**

- [ ] Oldest item first; check device agent name + case.
- [ ] Safe time to reboot? Confirm it's you → Reboot now.
- [ ] Not safe yet? Snooze 1h / Tonight / Later — do not ignore.
- [ ] After reboot, confirm the case auto-closed (verified).

## 10. Weekly report

Report tab → weekly report/PDF/text includes an **Agent actions** section:
plain-English summary, patches per device agent, auto-closed verified cases,
pending, failures, reboots waiting with age, and consent changes.

![Sample screenshot: weekly report Agent actions section with patches per device agent, pending reboot age and Download PDF button](screenshots/10-weekly-report.png)

## FAQ

**Will KirraWatch reboot my computer by itself?**
No. Reboot is always a separate confirmation by a logged-in user.

**I clicked Patch now by mistake — what now?**
Do not confirm it's you; close the card. If consent was saved, revoke it in
the Auto-patch card. Sample mode patches nothing regardless.

**Why is my case still open after patching?**
One guard has not passed: reboot waiting, re-scan still shows updates,
device not reporting healthy, or the patch failed. The case timeline says
which, in plain English.

**Once vs always — which should I pick?**
Once for a first test or shared device; always security for normal devices;
always all only with backups. You can revoke or change anytime (step-up required).

**Someone else uses this device. Can they consent?**
Consent is by the signed-in KirraWatch admin account, confirmed with
the Confirm-it's-you ladder (passkey, else password + authenticator, else full login credentials with a setup warning). Agree reboot windows with the device user first;
use Tonight/snooze to avoid interrupting them.

**Where do I see proof for Essential Eight patching?**
Agent Actions log + weekly report: consent, dry-run packages, signed job,
re-scan result, reboot decision and auto-close verification, per device agent.

## 11. Notifications — email, Telegram, webhook

Settings → **Notifications**: get alerts where you already are.

- **Email:** pick Gmail / Microsoft / custom preset. Gmail needs an
  **App Password** (Google Account → Security → App passwords, 2-Step
  Verification on) — never your normal password. Add recipients, press
  **Send test email**.
- **Telegram:** message **@BotFather** → `/newbot` → copy the bot token;
  message your bot once; chat ID from **@userinfobot**. Paste both, test.
  The weekly report arrives as a **PDF document** in Telegram.
- **Webhook:** paste a Discord / Slack / Teams / n8n incoming-webhook URL.
  Optional signing secret proves messages really came from KirraWatch.
- **WhatsApp:** planned via the official WhatsApp Business API only —
  no unofficial bridge (your number could be banned).
- Tick what to send: critical alert, Action Needed, case created/closed,
  patch done/failed, weekly report. Weekly schedule: pick day/time;
  email + Telegram get the PDF attached, webhook gets summary + link.
- Passwords/tokens are **encrypted, never shown again**; changing one
  asks Confirm it's you. Failed sends retry automatically (dedupe +
  rate-limit stop spam) and every send/failure appears in **Agent
  Actions** in plain English with tech detail.

![Sample screenshot: Settings Notifications with email, Telegram, webhook, weekly schedule and masked secrets, numbered callouts](screenshots/15-notifications.png)


## 12. Universal logs — any firewall, router or server

KirraWatch monitors **any firewall, router, switch, server, NAS or
application log** in plain English. You do not pick a brand: point the
device at KirraWatch and the format is auto-detected. Investigate, Cases,
Agent Actions, auto-patch and the weekly report work the same for every
source.

- **Syslog:** device remote-logging → KirraWatch IP, UDP/TCP **5514**.
- **Traffic flow:** NetFlow/IPFIX → UDP **2055**; sFlow → UDP **6343**
  (sampled = estimate, like a phone bill, not the conversation).
- **Device status:** SNMP traps → UDP **1162**.
- **File/API import:** an admin can POST JSON/CSV/XML/plain log files to
  `/api/ingest/file` with a token.
- Categories you will see explained: firewall, DNS, DHCP, VPN,
  RADIUS/login, web/proxy, email, antivirus/EDR, intrusion, patching.
- **Unknown format?** It is still stored and searchable in Events/Hunt —
  never dropped. Tell your admin the device type so a parser can be added.
- Safety: LAN only. Never port-forward the receiver ports.

![Sample screenshot: universal log receiver ports and formats, normalised plain-English events, unknown raw kept searchable](screenshots/16-universal-logs.png)

## 13. OS Logs — what happened on this computer?

![Sample screenshot: OS Logs timeline in plain English](../docs/screenshots/17-os-logs.png)

Open **OS Logs** (top menu or floating dock Menu). Every device gets one
timeline in plain English — no Event Viewer hunting.

1. Filter by OS (Windows/Linux/macOS/Android/iOS/Other), device or category,
   or search a user name, hostname or Event ID (for example `4625` =
   failed logon).
2. Read **What happened (plain English)** first; the original message is
   underneath for detail.
3. Serious or repeated? **Investigate**, then **Create Case** — evidence and
   a checklist are filled for you.
4. Windows/Linux/macOS agents capture live. Android/iPhone cannot stream
   full system logs (app sandbox): use **Import** with a bugreport/logcat
   (Android) or sysdiagnose/logarchive export (iOS). The portal says this
   honestly — import/health only, never pretend live.
5. macOS may show `<private>` — Apple hid that value; it is not missing data.

## 14. Ticketing — updates to your own ticketing system

Settings → **Ticketing** (below Notifications). Turn it on, add your
ticketing email address and/or webhook, tick job complete / case
created/closed / critical / weekly OS logs, edit the subject/body template
if you like, choose PDF/CSV attachment, set the weekly day/time, Save, then
**Send ticketing test** and confirm your ticketing system received it.
Email reuses the Notifications SMTP/App Password. Every send or failure is
in Agent Actions; failures retry automatically.

## 15. ISO install (sample scaffold — no ISO published yet)

![Sample screenshot: ISO first-boot shell banner](../docs/screenshots/18-iso-first-boot.png)

When the ISO is released: write it to USB, boot, read the KirraWatch shell
banner (logo, version, hostname, portal IP), open the portal IP, create
your admin in the setup wizard, enable TOTP/passkey, point syslog/flow
senders at the banner IP, enrol agents. KirraWatch is the default main
app; Wazuh/KirraNAS/Backup/Gate/NVR are optional user-choice installs.
Until then use the one-command installer — no ISO download exists yet.

## 16. Windows install — no Docker, no Linux needed (sample)

![Sample screenshot: Windows GUI installer wizard](../docs/screenshots/19-windows-server-installer.png)

Run `KirraWatchServer-Setup` as admin (unsigned sample: SmartScreen
**More info → Run anyway**, trusted build only). The wizard checks your
PC, asks folders and admin login, lets you tick firewall ports (LAN
only), installs the KirraWatch service, checks it answers and opens the
portal. Tray icon near the clock: Open, Status, Restart, Logs, Update,
Backup. Upgrades keep your data; uninstall asks whether to delete it.
WSL is optional advanced — you do not need it.

## 17. Installed Apps — clean up before imaging (you confirm)

![Sample screenshot: Installed Apps suggestions, alert decisions, Log Forwarder](../docs/screenshots/20-apps-alerts-forwarder.png)

Open **Apps**. The agent lists what is installed; KirraWatch suggests
likely unused/rubbish apps with a score and reasons (not used for months,
very large, starts at logon, duplicate version, toolbar/trial/cleaner
name, unknown publisher) and shows how many MB you could reclaim.
**KirraWatch never uninstalls anything.** For each app choose **Keep**,
**Ignore**, **Review later**, or **Remove confirmed** — then uninstall it
yourself in Windows/Linux/macOS, restart, and re-run the agent inventory
to confirm the list shrank before taking a disk image.

**Action menu (28 Dec 2026):** each Apps row has **Action ▾ — Investigate app (score reasons, related Events/OS Logs, next steps), Create Case, Search Events, Search OS Logs, Copy details, Keep / Ignore / Review later, Check update (winget read-only, older → newer), Update/Uninstall, Turn startup on/off and Open location — device actions only with consent (Update: once or always app updates; Uninstall/startup/open-location: one-time only) + Confirm-it's-you, signed allowlisted agent job, no arbitrary shell, unknown winget id/location blocked plainly, Case + Agent Actions (SAMPLE mock executor — nothing really changes yet). Agent reports install location + startup entry name (update agent + re-run inventory to fill them).

## 18. Alert decisions — Confirm, False alarm, Ignore

Red alert you expected (for example a manager login by you)? Cases →
**Alert decision**: enter the Case # or rule/device/category, choose
**Confirm** (real), **False alarm**, or **Ignore/suppress** with the
narrowest scope (device+category is best) and an expiry (30 days
default), and write the reason. Matching alerts hide until expiry;
events remain searchable. **Resolve/Reopen** manage the case. Every
decision is recorded — remove a suppression anytime to see alerts again.
**Action Needed clears immediately:** Resolve/Close/False alarm/Ignore
removes the entry and warning flag straight away; **Reopen** brings it
back. Click the **KirraWatch logo/title** at the top from any page to
go to Overview at the top.

## 18b. Windows agent tray icon

Near the clock: KirraWatch logo. Right-click: **Status**, **Open
portal**, **Pause/Resume logs** (paused = nothing sends until resume),
**Apps inventory now**, **Update check**, **Restart agent**, **Logs**,
**Uninstall**. Double-click opens portal. Exit tray does not stop the
agent. Screenshot 22.

## 19. Log Forwarder — one gateway destination, many SIEMs

If your gateway/firewall allows only one SIEM/syslog destination, point
it at KirraWatch. Settings → **Log Forwarder**: add each other SIEM/SOC
(syslog, CEF, JSON or webhook), set filters (severity/category/vendor/
action) and rate limit, Save, **Send test**, and confirm arrival there.
Failures retry automatically and show in Agent Actions. A gateway API
usually lists devices/clients and health — it does not replace the
syslog/flow event stream, which is why KirraWatch relays it.

## 20. Comparison trial — keep your current provider

You do not replace anything to try KirraWatch. Your existing SIEM/SOC
stays in production; KirraWatch receives the same events in parallel —
relay in the middle (gateway's one destination to KirraWatch, forwarded
copy to your provider), provider collector tee, SPAN/flow duplicate, or
API poll for names/health only. For 2–4 weeks compare the same alerts:
which explanation is plainer, which investigation is faster, false
alarms, Cases, and the weekly report. No production changes; rollback
is one setting. Full guide: `docs/COMPARISON-TRIAL.md`.

**Handled warnings turn GREEN:** Handled warnings turn GREEN: closing/resolving a case (matched by category, title, source or device — even older cases with no category saved) turns its warning green '— handled' with case number, leaves Action Needed, and counts new matching events since close without instantly reviving RED. After 24h, if still happening, it reminds again. Reopen brings RED back at once. Events never deleted.

**Full menu everywhere:** Full menu everywhere: Overview, Events / Hunt, OS Logs, Apps, Cases, Agent Actions, Patching, Report, Threat Intel & Rules, Integrations, Help, Settings — in top nav and floating dock menu. Patching and Agent Actions are their own sections. Mobile nav scrolls sideways so nothing is hidden.

**Custom Dashboard + full width:** 📊 Dashboard tab (next to Overview, also in floating dock menu) is your own page — widgets for overall status, Action Needed, events/blocked/critical/failed logins/open cases (24h), warnings, timeline, top categories/devices/countries/ports, sources, Essential Eight and weekly summary. ✏ Edit layout: drag widgets to move, −/+ narrower/wider, ↕ taller/shorter, × remove, ＋ Add widget, 💾 Save layout (saved in this browser, restored next visit), ↺ Reset. Portal panels now use the full screen width on every tab — no black space on wide monitors. **Responsive screen adaptation:** every window adapts to screen size — wide monitors stretch charts/tables with no dead gaps (Report/Network health/Essential Eight donut scales, bars take the remaining width), narrow screens stack panels, submenus scroll sideways, top nav scrolls, and tables scroll inside their window instead of compressing columns. Screenshot 30.

![KirraWatch Dashboard — real portal widgets, demo data, Edit layout drag and resize](screenshots/28-dashboard.png)

**Themes (Kirra standard, all repos):** Theme picker in the top header — 🟣 **Purple** (default), ⚪ **White**, ◻ **Kirra** clean light with purple accent, 🌙 **Midnight**, 🌊 **Ocean**. Applies immediately to every window (cards, tables, submenus, dock, floating windows), is saved in this browser (`kirrawatch-theme`) and applied before first paint on the next visit. Same five themes and picker in every Kirra portal/app and live demo, so users get the same choice everywhere. Screenshot 31 (`docs/screenshots/31-themes.png`).

**Floating action window:** Any Apps/Patch command that makes you wait (Check update, Update, Uninstall, Investigate, Create Case, decision, dry-run, Patch now, revoke) opens a floating portal window: progress bar %, current step, plain log, result, and next-step options (e.g. Update… after a check, Agent Actions, Cases). Minimise (–) keeps a small header to reopen and check status; Close (×) dismisses — result stays in Agent Actions.

**Inbuilt confirmation window:** every confirmation in the portal (app update/uninstall/startup/open-location, removal decision, Wazuh install, new agent token, assign case, copy summary, errors) uses KirraWatch's own floating confirmation window — never the browser confirm/alert/prompt popup. Esc cancels, Enter confirms, focus returns to the button you clicked.

**Rescan machine + agent interval:** Apps and OS Logs tabs have a 🔄 Rescan machine button and show the agent check-in interval (e.g. every 5 min, last seen, agent version). Rescan queues a request; the agent picks it up on its next check-in and sends fresh apps inventory / OS logs, then marks it done — result in Agent Actions. Winget ids now come from the agent's real `winget list` plus a wider name map (Capture One 23, .NET Desktop Runtime, VC++ Redistributable, 7-Zip…); unknown-id uninstall gives a plain-English error with Settings > Apps steps, nothing changed.

**Grouped searchable dropdowns:** Grouped searchable dropdowns: device (grouped by OS + reporting/recent/stale), OS category, user/Event ID/channel, Apps status/score, Agent Actions device/action/status and Patching device/platform/scope are searchable comboboxes with counts, an All option, recent/favourite in this browser, and free-text fallback. Options build automatically from live data (`/api/filter-options`) — no manual list to maintain, so new devices/categories appear on their own and long lists stay short by grouping.

**Submenus (every tab):** same neat left submenu structure on all menu tabs — Overview Summary/Warnings/Activity/Network, Events Search/Export, OS Logs Timeline/Weekly/Import, Apps List/Action/Investigate, Cases, Agent Actions Log/Weekly, Patching Dry-run/Consent, Report, Threat Intel, Integrations, Help topics, Settings. One panel at a time, last choice remembered, mobile scrolls sideways, floating dock stays available.

![Sample screenshot: Help left submenu, Submenus topic selected, one panel at a time](screenshots/27-submenus.png)

**Report at a glance:** Report tab opens with a visual summary — status, big KPI numbers (events/blocked/allowed/serious/failed logins/open cases/Essential Eight/warnings), donut chart for action mix and Essential Eight, bar charts for weekly totals and top categories, Network Health chart, and all 8 Essential Eight controls expanded with evidence bars (evidence seen, not a maturity score; evidence/gap/action/source each). **Open detailed report (new tab)** and **Open PDF (new tab)** show the full formatted report (warnings, evidence, devices, Network Health, Agent Actions, Essential Eight); **Download PDF** saves it. Screenshot 29 (sample).

![Sample screenshot: Report at a glance with KPI numbers, donut/bar charts and Essential Eight expanded](screenshots/29-report-visual.png)

**Events table:** fixed compressed columns — table has a minimum width with horizontal scroll on narrow screens; Time, Action, Source/Dest IP and Port stay on one line (monospace IPs), Category/Message keep readable minimum widths, Create Case button never wraps. Same for Investigate evidence table.

**Integrations — KirraWatch main settings first:** Integrations opens on ⭐ KirraWatch — main settings: live status, agent token (show/copy/hide, generate new), receiver ports table (portal 8767, HTTPS 9443, syslog 5514 UDP+TCP, NetFlow/IPFIX 2055, sFlow 6343, SNMP traps 1162, API/webhook/file import, KirraWatch Agent) with per-receiver status and agents reporting. Wazuh and other integrations follow in the submenu as optional add-ons.


## Opening KirraWatch by name (0.5.3)

Open **https://kirrawatch.local:9443/** — that name is KirraWatch's own
hostname. First time on each device: download the KirraWatch CA
certificate (`http://<server-ip>:8767/kirrawatch-ca.crt`), trust it, then
open the hostname address and sign in. Use the name, not the IP address:
passkeys only work on a hostname over HTTPS. If the name does not open,
your network may need one DNS/hosts entry `kirrawatch.local` pointing to
the KirraWatch server IP — ask whoever set up your router, or see the
Tech SOP. `http://<server-ip>:8767/health` shows a simple status page
(status + version) that support can ask you to check.

**Hostname and IP address side by side (0.5.3):** wherever KirraWatch
lists a device — Events/Hunt, investigation, dashboard devices, Cases,
Agent Actions and the weekly report — you now see a **Hostname** column
next to the **IP address** column (destination hostname/IP too), so you
can tell which machine it is without memorising addresses. The name
comes from your own alias, the agent on that device, or your local
network; if KirraWatch does not know it, it says Unknown — it never
guesses. You can search and sort by hostname or by IP.
