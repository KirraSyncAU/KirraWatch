KirraWatch Agent portable 0.6.1
================================
Concept, idea and project management: Rasel Mahmud (founder).
Developers: Ashi and Arizrah. MIT. Copyright contact:
KirraSyncAU@gmail.com. GitHub: https://github.com/KirraSyncAU/KirraWatch

EASIEST: KirraWatchAgent-Portable.exe (from Build-All downloads)
  Double-click -> Administrator prompt (UAC) once -> tray icon +
  portal in browser. No install, NO login.

PORTABLE ZIP: unzip anywhere, double-click Start-KirraWatchAgent.cmd
  Tray icon near the clock; double-click it any time to reopen the
  portal. Right-click: Status,
  Open Watch Agent portal (this PC - 127.0.0.1:8782),
  Open KirraWatch server portal (your configured server address),
  Post-Install / Patch, Pause/Resume logs, Apps inventory, Logs,
  About, Exit tray.

PORTAL: http://127.0.0.1:8782/  (this PC only, no login)
  Dashboard, Post-Install, Patch Applications, Remove Apps, Status,
  Log Viewer, Help -> About, Settings. Cards/List view toggle, theme
  selector, beginner guides.

CONNECT TO YOUR KIRRAWATCH SERVER (optional, for heartbeat/patching):
  1. KirraWatch server portal -> Integrations -> Generate agent token
     (shown once, copy it).
  2. Agent portal Settings / config file
     %ProgramData%\KirraWatchAgent\kirrawatch-agent.json :
     {"server":"https://YOUR-SERVER:9443","token":"PASTE-TOKEN",
      "interval_minutes":5}
  Never share the token. Installed version also runs heartbeat as
  scheduled task "KirraWatch Agent" at logon.

REMOVE PORTABLE: exit tray, delete the folder. Config/state in
%ProgramData%\KirraWatchAgent can be deleted too if you want a clean
removal (that deletes server/token settings).
