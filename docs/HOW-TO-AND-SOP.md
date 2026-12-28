# KirraWatch How-to Guide and Standard Operating Procedures (SOP)

**KirraWatch by KirraSyncAU — Enterprise-grade SIEM / SOC, simplified**
Concept, idea and project management — Rasel Mahmud

Plain-English help for users, managers and board members. In the portal, click
**?** next to any topic heading for direct help, or open **Help ?** in the menu.
Download the same guide as PDF from **Help ? → Download How-to + SOP PDF**
(`/api/help.pdf`).

![KirraWatch summary](screenshot-summary-sample.png)

## 1. Overview — overall status

1. Open **Overview**.
2. Read the traffic light: **green** = no action, **amber** = review,
   **red** = act now.
3. Click the arrow on a warning to expand the explanation and suggested action.
4. Click **🔎 Investigate** on any warning/alert for the full investigative report: devices (name + IP), destinations, ports, timeline, related activity, evidence events, verdict and next actions. From there: **Open in Events/Hunt**, **Create Case from this** (prefilled), or **Copy investigation summary** — no manual searching.
5. Check **Where data came from** — source, data type, last received.
6. If action is needed, open a **Case** so the work is tracked.

## 2. Cases — what they are and how to use them

A **case** is a work ticket for one security issue: who owns it, the evidence,
investigation timeline notes, resolution and closure. Open a case when a
warning needs follow-up — not for every blocked log (blocked = stopped, good).

![Cases workflow](screenshot-cases-howto.png)

### Create a case (step by step)

1. Go to **Cases → Create case**.
2. Title: device + issue, e.g. `KIRRA-HPTV torrent/P2P blocked`.
3. Severity: **critical** = serious allowed/active, **high** = repeated,
   **medium** = review, **low** = tidy-up.
4. Assignee/owner and due date.
5. Device/hostname and source (e.g. Firewall / gateway, endpoint manager, KirraWatch Agent).
6. Evidence: event time, source/destination IPs, port, screenshot or report
   reference. Find it first in **Events / Hunt**.
7. First note: what happened and your first check. Click **Create case**.

### Investigate, resolve, close

1. **Assign** — set/change the owner (case moves to *investigating*).
2. **Investigate** — add timeline notes as you work: what you checked, what
   you found. The timeline is your audit trail.
3. **Contain/fix** — isolate the device, block the destination, scan for
   malware, patch, remove the app, or reset password + MFA if unsure.
4. **Save resolution** — what was done and how you verified it
   (e.g. "Removed torrent app, AV scan clean, no repeat events in 24h").
5. **Resolved → Close** only after verification. **Reopen** if it returns.

### Case SOP

| Stage | Standard procedure |
|---|---|
| Triage | Serious + allowed first. Blocked-only usually monitor. |
| Contain | Isolate device / block destination / reset credentials+MFA if unsure. |
| Investigate | Events/Hunt evidence, device owner, timeline notes. |
| Fix | Scan, patch, remove app, change firewall rule. |
| Verify | No repeat events; test clean. |
| Close | Resolution + evidence recorded; reviewed in weekly report. |

## 3. Help Centre and ? buttons

![Help Centre](screenshot-help-centre.png)

1. Click **?** beside any heading (Cases, Report, Essential Eight, Network
   Health, sources, integrations…).
2. The **Help Centre** opens at that exact topic.
3. Follow the numbered steps, or search help (e.g. `cases`, `netflow`,
   `network drop`).
4. **Download How-to + SOP PDF** for offline/board use.

## 4. Events / Hunt — search the logs

1. **Events / Hunt** tab.
2. Search a device name, IP, `disconnected`, `dhcp`, `wan`, or a threat name.
3. Filter by action / source / severity / country / port.
   Blocked = stopped (good). Allowed + serious = check first.
4. Export CSV/JSON as evidence; reference it in the Case.

## 5. Report — weekly summary and PDF

![Weekly report](screenshot-report-sample.png)

1. **Report** tab.
2. **Open weekly report (new tab)** to read or print.
3. **Download PDF** — branded KirraWatch + KirraSync AU report for
   management/board: status, warnings, sources, devices, Network Health,
   Essential Eight, next steps.
4. Review the action list weekly; create Cases for open actions.

## 6. Network Health — did the network drop?

1. **Report → Network health** (or the Overview SOC panel).
2. Read the verdict and evidence timestamps: silent gaps where every source
   stops together suggest WAN/ISP/gateway; client disconnect clusters suggest
   DHCP/session/AP roaming.
3. Click **Show disconnect logs in Events/Hunt** to verify yourself.
4. Follow the action: gateway WAN, AP roaming, DHCP lease, ISP.

## 7. Essential Eight — where you stand

1. **Overview** or **Report → Essential Eight**.
2. Expand each of the 8 ASD controls: evidence, gap, action, source.
3. Create Cases for gaps, with owners and due dates.
4. Honest label: indicative guide from logs — not a formal audit and not a
   maturity-level claim.

## 8. Data sources — where data came from

- **Firewall/gateway — syslog:** security diary messages (CEF/LEEF/key=value/JSON/XML/CSV auto-detect)
  (blocked threats, P2P blocks, admin activity). Port **5514**.
- **NetFlow/IPFIX:** traffic summaries like a phone bill — who talked to
  whom, how much data. Port **2055**.
- **Endpoint manager:** endpoint alerts forwarded by the manager (file changes,
  vulnerabilities, logins).
- **KirraWatch Agent:** device health sent direct (hostname, patch,
  antivirus, firewall, logins).

Check **last received** is recent for each source. No data: check sender
IP/port/firewall, then send a test event.

## 9. Integrations — connect a source

1. **Any firewall/router/server:** remote syslog server = KirraWatch IP, port 5514 (UDP/TCP); flow export 2055, sFlow 6343, SNMP traps 1162; API/file import `/api/ingest`;
   CyberSecure → Traffic Logging → NetFlow collector = KirraWatch IP,
   port 2055. Apply, Send Test Event.
2. **Endpoint manager:** manager forwards alerts to KirraWatch webhook/syslog — follow
   the Integrations setup guide in the portal.
3. **KirraWatch Agent:** install on Windows/Linux/macOS; enter server URL
   (`http://<kirrawatch-ip>:8767`) and the existing token. To find it:
   sign in as admin → **Integrations** → **KirraWatch Agent — direct
   data** (expanded by default) → type the admin password → **Show existing agent token** →
   **Copy token** → paste into the installer → **Hide**. It auto-hides after
   60 seconds. Do not generate a new token unless you update every agent;
   never share the token in chat, email or screenshots.
4. Confirm the source card on Overview updates.

![Show existing agent token — sample screenshot, token masked](screenshot-agent-token-help.png)

![Windows EXE/MSI agent install — sample screenshot, token masked](screenshot-windows-agent-install.png)

Windows EXE/MSI: run `KirraWatchAgent-Setup-0.2.0.exe` or
`KirraWatchAgent-0.2.0.msi`; SmartScreen unsigned warning → **More info →
Run anyway** only for your trusted build; server
`http://192.168.11.29:8767`; paste existing token; **Next → Install →
Finish**; verify Windows hostname in Overview source card + Assets.

## 10. Threat Intel, Rules and Settings

- Add only trusted known-bad IPs/CIDRs to Threat Intel.
- Tune alert thresholds to reduce noise; open a Case for real hits.
- Settings: change one thing, save, send a test event, confirm Overview is
  still receiving. Record the change in a Case/change note.

## Standard Operating Procedure — daily / weekly / monthly

**Daily**
- Check Overview traffic light. Red/amber warnings get a Case owner same day.
- Investigate with Events/Hunt evidence; record timeline notes in the Case.
- Contain first if unsure: isolate device, block destination, reset
  credentials/MFA.

**Weekly**
- Report PDF to management/board.
- Review open Cases, Network Health and Essential Eight gaps.
- Agent Actions log: failures/blocked, Action Needed reboot age, auto-closed
  verified cases, consent changes (see [TECH-SOP.md](TECH-SOP.md) §8).
- Close only after verification; record resolution and evidence.

**Patching (Phase 1 SAMPLE — mock executor, nothing real patched/rebooted)**
- End users: [END-USER-GUIDE.md](END-USER-GUIDE.md) — warnings, Patch now,
  consent once/always, Confirm it's you, dry-run, Cases, Agent Actions,
  reboot popup (Snooze 1h/Tonight/Later), Action Needed, weekly report, FAQ.
- Tech users: [TECH-SOP.md](TECH-SOP.md) — normalised flow
  warning→Investigate→Case→consent→step-up→dry-run→signed job→verify→
  auto-close/reboot pending, RACI, escalation by age, failure/rollback,
  onboarding/de-enrol, troubleshooting. Sample screenshots in
  `docs/screenshots/`, also embedded in portal Help ? topics.

**Monthly**
- Test a backup restore. Review assets and unknown devices.
- Patch agents/endpoints. Rotate tokens if staff change.
- Review alert thresholds and threat-intel list.


## Security — HTTPS, 2FA, passkey, KirraNAS SSO

See [SECURITY-SSO.md](SECURITY-SSO.md): download/trust KirraWatch CA, use HTTPS hostname (passkeys need hostname, not IP), enable TOTP 2FA + recovery codes, register passkey, KirraNAS landing-page SSO with local app-login fallback.
