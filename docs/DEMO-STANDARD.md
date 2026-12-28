# Kirra Demo Standard

Approved by Rasel Mahmud, 28 Dec 2026. Applies to all Kirra projects.

**Idea:** every Kirra project gets one live demo site so a user can experience
what the project is and how it feels *before* installing or committing.
Try before install.

## Rules

1. **Demo hub** — one hub page (planned: `demo.kirrasync.au`) with a card per
   project: Live Demo, screenshots, features, maturity label, install link.
   Each repo README and GitHub description carries a **▶ Try live demo** link.
2. **Sample data only** — invented device names and documentation IP ranges
   (192.0.2.0/24, 198.51.100.0/24). Never real hostnames, IPs, users, logs,
   screenshots of a real portal, tokens, keys or passwords.
3. **DEMO banner** — a clear, always-visible banner: "DEMO — sample data".
   Demo state is labelled on every screen, screenshot and report.
4. **Read-only / reset** — visitors can click, investigate and try flows, but
   nothing persists for the next visitor. Static one-page demos reset on
   reload; hosted demos reset on a schedule. No visitor data is collected.
5. **Mock privileged actions** — patch, reboot, delete, restore and similar
   actions are simulated and labelled SAMPLE/MOCK. A demo never touches a
   real device.
6. **No real portal exposed** — never publish a real home-lab/business portal
   as the demo. No real agents, enrolment keys, SSO or admin login in a demo.
7. **Real UI feel — exact portal** (Rasel, 28 Dec 2026: "live demo doesn't
   look like our portal"): the demo IS the real portal page — same layout,
   top menu, left submenus on every tab, Dashboard widgets, floating dock,
   themes — generated from the portal code (`tools/build_demo.py`) with
   sample API data behind a fetch stub. Never a separate simplified page.
   Rebuild the demo after every portal change (update SOP).
8. **Honest maturity** — demo copy states what is built, sample/mock, planned
   or roadmap. A demo must not imply a feature is released before it is.
9. **Screenshots** — README/docs screenshots come from the demo (sample data),
   with alt text, matching the current UI.
10. **Cheap + safe hosting** — static files only where possible (GitHub Pages
    or the demo hub), no backend, no database, no home-lab exposure.
11. **Credit + disclaimer** — every demo page shows: "Concept, idea and
    project management — Rasel Mahmud", Kirra Sync AU, MIT licence note, and
    a short disclaimer that demo data is fictional.

## Publishing route — GitHub Pages (no hosting needed)

Rasel, 28 Dec 2026: demo live on GitHub, no extra hosting.

GitHub Pages "deploy from a branch" only offers `/` (root) or `/docs` —
there is no `/demo` folder option. So each repo keeps the demo at
**`docs/demo/index.html`** (plus `docs/.nojekyll`), giving:

`https://kirrasyncau.github.io/<Repo>/demo/`

Enable once per repo (owner login, Rasel):
1. Repo → **Settings** → **Pages**
2. Source: **Deploy from a branch**
3. Branch: **main**, folder: **/docs** → **Save**
4. Wait ~1 minute, open `https://kirrasyncau.github.io/<Repo>/demo/`

KirraWatch: `https://kirrasyncau.github.io/KirraWatch/demo/`
(source also kept at `demo/index.html` in the repo root — keep both in sync,
`docs/demo/` is the published copy).

README link copy (exact, for Rasel's approval before adding):
`▶ **Try the live demo** (sample data, nothing to install): https://kirrasyncau.github.io/KirraWatch/demo/`

## Demo queue (one at a time, KirraWatch first)

1. **KirraWatch** — built 28 Dec 2026: `demo/index.html` in this repo.
   Publishing pending Rasel's approval of the route + README link copy.
2. KirraNAS (Arizrah) — portal feel, app store, Agent Actions (planned label).
3. KirraDisk / KirraDeploy / KirraRescue — plan-only wizard feel, typed ERASE mock.
4. KirraPlay Suite — player/library/cast feel (after 0.7.7 delivery fix proven).
5. KirraNVR, KirraBackup, KirraEncode, KirraGate, KirraRMM.
6. PikiStudio — already live in browser; link as its demo.
