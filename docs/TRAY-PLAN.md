# KirraWatch tray icon — Windows built, Linux/macOS plan

> 30 Dec 2026: Ashi confirmed tray **0.5.2**; the kit/EXE is on the share
> drive and is **not in this repo head** (repo tray source below is the
> 0.5.0 build). Do not claim 0.5.2 source is published here until the kit
> is merged and a real Windows install/upgrade/tray/uninstall test passes.
> KirraWatch itself is 0.5.3 (hostname + /health). Credit: founder/
> concept/project management Rasel Mahmud; developers Ashi + Arizrah;
> KirraSyncAU@gmail.com.

## Windows agent tray (built, agent 0.5.0)
`agent/windows-installer/KirraWatchAgentTray.ps1` — native NotifyIcon with
KirraWatch logo (`kirrawatch.ico`), no extra dependencies. Installed by
EXE (Inno) and MSI (WiX), Start-menu shortcut, auto-start at logon
(HKCU Run `KirraWatchAgentTray`, removed on uninstall). Upgrade keeps
config/token; tray script replaced in place.

Menu: **Status** (paused/sending + portal answering) · **Open portal**
(from agent config server) · **Pause/Resume logs** (pause file
`kirrawatch-agent-paused.json`; agent stops heartbeat/OS-log/apps
sending, status still works) · **Apps inventory now** (`--apps-once`) ·
**Update check** (installed version + releases page; newer Setup
upgrades, config kept) · **Restart agent** (admin prompt, scheduled
task) · **Logs** · **Uninstall** (Programs and Features) · **Exit tray**
(agent keeps running). Double-click opens portal.

Not yet verified on a real Windows desktop — Rasel builds EXE/MSI from
the build kit and tests install/upgrade/tray/uninstall.

## Linux tray (plan, feasible)
AppIndicator/StatusNotifierItem (GNOME extension may be needed; KDE/
XFCE native) via Python `pystray` or Gtk.StatusIcon fallback, .desktop
autostart in `~/.config/autostart/`, same menu, pause file in
`/etc/kirrawatch-agent-paused.json` or `~/.config/kirrawatch/`.
Headless servers: no tray, CLI `--status` only — detect DISPLAY.

## macOS tray (plan, feasible)
Menu-bar app via `rumps`/PyObjC NSStatusItem with KirraWatch icon,
LaunchAgent autostart (`~/Library/LaunchAgents/`), same menu, pause
file in `~/Library/Application Support/KirraWatch/`. Needs signing/
notarisation for smooth Gatekeeper; unsigned sample first.

Shared rule all OS: tray is a controller only — agent service/task does
the work; exiting tray never stops protection; pause is explicit,
visible in Status, and logged in portal Agent Actions on resume.
