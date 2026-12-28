# Comparison / trial mode — run KirraWatch beside your existing provider

Concept, idea and project management — Rasel Mahmud · KirraSyncAU

**Your existing SIEM/SOC provider stays in production.** KirraWatch runs
in parallel on the same events so you can compare analysis side by side
before deciding anything. No rip-and-replace, no production rule changes,
no blocking/auto-patch changes during the trial, and a rollback that is
one setting (or nothing at all). The point is to prove **better
analysis** — plainer English, faster investigation, fewer false alarms,
a weekly report a manager can read — not more alerts.

![Sample screenshot: Installed Apps suggestions, alert Confirm/False alarm/Ignore, Log Forwarder fan-out](screenshots/20-apps-alerts-forwarder.png)

## Four ways to feed KirraWatch in parallel (pick one)

### A. Relay in the middle (gateway has only one SIEM destination)
Gateway/firewall single SIEM destination → **KirraWatch** (syslog 5514,
flow 2055) → Log Forwarder sends a filtered copy to your existing
provider (and any other SIEM) as syslog/CEF/JSON/webhook, queue +
retry + rate limit + test + Agent Actions.
- Best when: the gateway allows one destination only (common).
- Check first: send a test and confirm your provider still receives,
  parses and alerts as before — format conversion (e.g. to CEF/JSON)
  can change fields, so validate rules/dashboards on the forwarded copy.
- Rollback: point the gateway destination straight back at the provider.
- Watch: KirraWatch is in the path — monitor forwarder queue depth and
  failures in Agent Actions during the trial.

### B. Provider collector tee (production untouched)
Your existing provider's collector/agent also forwards a copy to
KirraWatch (syslog/CEF/JSON, webhook, or `POST /api/ingest`).
- Best when: the provider supports a second output/forwarding rule.
- Production path does not change at all; KirraWatch is read-only.

### C. SPAN / flow duplicate (passive)
Switch SPAN/mirror port or a second NetFlow/IPFIX/sFlow export target
sends a duplicate stream to KirraWatch (flow 2055, sFlow 6343).
- Best when: you want network evidence with zero sender changes.
- Honest limits: flow is metadata (who talked to whom, ports, bytes),
  sFlow is sampled/estimated, SPAN can drop under load and sees no
  encrypted payload. Pair with syslog where possible.

### D. API poll (limited — enrichment only)
Poll the gateway/provider API for device/client inventory, names,
firmware and health.
- Honest limits: APIs usually do **not** expose the full event log
  (firewall/IPS/auth/Wi-Fi outcomes are push syslog/CEF). API-only
  cannot prove detection parity — use it to enrich names, not as the
  trial feed.

## Side-by-side report (same events, same window)

Run 2–4 weeks on the **same events and same time window**, then compare:

| Measure | Existing provider | KirraWatch | How to check |
|---|---|---|---|
| Events received (by category/device/severity) | | | Daily counts both sides; explain gaps/duplicates |
| Ingestion lag (event → searchable) | | | Test event timestamp both sides |
| Plain-English verdict | | | Manager reads top summary: what happened, action needed? |
| Time to investigate | | | Stopwatch: find device, why blocked/allowed, evidence, owner |
| Cases | | | One-button Create Case, checklist, mitigation filled? |
| False alarms | | | Count + Confirm/False alarm/Ignore with scope/expiry/audit |
| Weekly report | | | PDF a manager understands + Agent Actions + Essential Eight |
| Agent/device coverage | | | Named devices, OS Logs, patch/apps inventory |
| Effort + cost | | | Admin hours, licence/infra, LAN-only footprint |

Timed tasks (same alert both sides): 1) Which device and user?
2) Blocked or allowed, and why? 3) Show the evidence events.
4) Create a case with next actions. 5) Mark the expected login a false
alarm so it stops paging. Record minutes and clicks, not opinions.

## Success criteria and exit

- Decide before starting: e.g. same event coverage (± explained gaps),
  investigation at least as fast, false alarms handled with audit,
  weekly report accepted by management.
- Trial is read-only: no firewall rule, blocking or auto-patch changes
  from KirraWatch during comparison; consent-first actions stay sample
  until you approve a named test device.
- Privacy/security: LAN-only, never port-forward receivers, allowlist
  senders, retention agreed, secrets in portal only (encrypted/masked).
- Exit either way: keep provider only (remove the tee/relay, delete
  trial data), keep both (KirraWatch plain-English layer + provider
  depth), or migrate later with the forwarder already proven.
