# Kirra Update SOP — every feature/change, every time

Owner: Rasel Mahmud / Kirra Sync AU. Applies to KirraWatch and all Kirra
projects/portals. No feature is "done" until this checklist is done or an
item is honestly marked N/A / planned with a reason.

## Checklist (copy into the task/PR)

- [ ] **Description** — headline is our function first, no brand names in
      headline copy; compatibility detail lower down, generic wording.
- [ ] **Features list** — README Features updated; built vs planned/sample
      labelled honestly; limits stated (e.g. mobile import-only).
- [ ] **GitHub About copy** — exact About text updated in README; owner
      pastes it into GitHub About ⚙ (code cannot set About). Topics/homepage
      checked in the paste list.
- [ ] **Live demo page** — demo section added/updated, sample data only,
      DEMO banner, mock actions, no real hosts/IPs/tokens; `demo/index.html`
      and `docs/demo/index.html` identical; menu/dock links include it.
- [ ] **Help** — portal Help topic (plain + steps) added/updated.
- [ ] **End-user guide** — plain-English section with screenshot + alt text.
- [ ] **Tech SOP** — process, controls, limits, troubleshooting, deploy state.
- [ ] **Screenshots** — sample/mock, labelled SAMPLE, visually checked,
      in Help + guides + README where relevant; regenerate, don't hand-edit.
- [ ] **Tests** — mock tests for the feature (no real sends/devices),
      full suite + JS check pass; counts reported.
- [ ] **Agent Actions** — agent/portal actions logged plain + tech detail;
      auto-create Case, auto-close only when verified, Action Needed.
- [ ] **Notifications/ticketing** — if relevant: events, templates,
      schedule, queue/retry, test button, Agent Actions send/failure log.
- [ ] **Version/changelog** — version bumped where user-visible;
      CHANGELOG.md entry with date, built/planned, deploy state.
- [ ] **Verify links** — README/demo/docs links and demo URL checked;
      pushed ≠ delivered: verify live link/version before claiming done.
- [ ] **Honest built/planned** — sample/mock labelled; no live claim until
      deployed + verified (login, feature row, test send where relevant).
- [ ] **Deploy state stated** — built / pushed / deployed / verified,
      with blocker named (e.g. desktop ACL) and exact owner next step.
- [ ] **Shell/terminal branding** — logo/banner, name, version, hostname,
      portal IP (KirraNAS style) in MOTD/issue/profile/first-boot where
      the product has a shell; no secrets in banner.
- [ ] **Credit/disclaimer** — Concept, idea and project management —
      Rasel Mahmud; MIT © Rasel Mahmud; LAN-only/no-port-forward warnings.

## Applied example — OS Logs + ticketing (28 Dec 2026)

Description/Features/About copy updated (OS Logs, ticketing), demo section
added (identical copies), Help topics os-logs + ticketing, End-User Guide
§13–14, Tech SOP §14, screenshot 17 (sample, visually checked), mock tests
T25, Agent Actions logging for ticketing sends, notifications SMTP reused,
agent 0.3.0 + CHANGELOG entry, links verified in tests. Deploy state:
built/pushed, **not live** — deploy after owner desktop Tailscale ACL step,
then verify HTTPS login, OS Logs row and ticketing test.
