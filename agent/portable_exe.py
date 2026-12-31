#!/usr/bin/env python3
"""KirraWatchAgent-Portable.exe entry point (PyInstaller onefile).

Double-click: UAC once (requireAdministrator manifest), tray icon +
local portal http://127.0.0.1:8782/ in the browser, NO login, no
install. Any agent argument (--portal/--config/--version/--once/
--apps-once/--loop ...) is passed straight to the agent, which is how
the tray script launches this same EXE as KirraWatchAgent.exe.
Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
"""
import os, shutil, subprocess, sys, time, urllib.request, webbrowser
os.environ.setdefault("PYTHONUTF8", "1")  # emoji plan text must never hit cp1252 (Rasel 31 Dec)
os.environ.setdefault("PYTHONIOENCODING", "utf-8")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (HERE, ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

PORTAL = "http://127.0.0.1:8782/"


def _health_ok():
    try:
        with urllib.request.urlopen(PORTAL + "health", timeout=2) as r:
            return r.status == 200
    except Exception:
        return False


def _stage_tray():
    """Tray script + icon + agent EXE in a stable folder (the onefile
    temp dir vanishes on exit, so the tray must not point into it)."""
    base = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                        "KirraWatchAgent", "portable")
    os.makedirs(base, exist_ok=True)
    bundle = getattr(sys, "_MEIPASS", HERE)
    for name in ("KirraWatchAgentTray.ps1", "kirrawatch.ico"):
        for cand in (os.path.join(bundle, name),
                     os.path.join(HERE, "windows-installer", name)):
            if os.path.exists(cand):
                shutil.copyfile(cand, os.path.join(base, name))
                break
    exe = os.path.join(base, "KirraWatchAgent.exe")
    if getattr(sys, "frozen", False):
        try:
            if os.path.abspath(sys.executable) != os.path.abspath(exe):
                shutil.copyfile(sys.executable, exe)
        except Exception as e:
            print(f"Note: could not stage agent EXE copy ({e}); "
                  "portal still opens from this EXE.")
    return base


def main():
    if len(sys.argv) > 1:
        import kirrawatch_agent
        kirrawatch_agent.main()
        return
    print("KirraWatch Agent portable 0.6.2")
    print("No install, no login. Local portal only: " + PORTAL)
    print("Config/state: %ProgramData%\\KirraWatchAgent "
          "(server + token set in portal Settings / server Integrations)")
    if _health_ok():
        print("Portal already running - opening browser.")
        webbrowser.open(PORTAL)
        return
    stage = _stage_tray()
    tray = os.path.join(stage, "KirraWatchAgentTray.ps1")
    if os.path.exists(tray):
        print("Starting tray icon (double-click it any time to reopen)...")
        subprocess.Popen(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-WindowStyle", "Hidden", "-File", tray,
             "-InstallDir", stage, "-Open"],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    else:
        print("Tray script not bundled - starting portal directly...")
        subprocess.Popen([sys.executable, "--portal"],
                         creationflags=getattr(subprocess,
                                               "CREATE_NO_WINDOW", 0))
    for i in range(60):
        if _health_ok():
            print(f"Portal ready after {i * 0.5:.0f}s - opening browser.")
            webbrowser.open(PORTAL)
            print("Done. Agent keeps running from the tray icon; "
                  "this window can close.")
            return
        time.sleep(0.5)
    print("ERROR: portal did not answer on " + PORTAL + "health")
    print("Log: %ProgramData%\\KirraWatchAgent\\kirrawatch-agent-tray.log")
    input("Press Enter to close...")
    sys.exit(1)


if __name__ == "__main__":
    main()
