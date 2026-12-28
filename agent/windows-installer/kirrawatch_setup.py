#!/usr/bin/env python3
r"""KirraWatch Agent — GUI setup (server + token), bundled as
KirraWatchAgentSetup.exe by PyInstaller. Writes kirrawatch-agent.json to
%ProgramData%\KirraWatchAgent (NOT Program Files: standard users cannot
write there), tests the connection, registers the scheduled task, starts
the tray icon. Legacy Program Files config is read and migrated.
Silent use: KirraWatchAgentSetup.exe --server URL --token TOKEN [--no-task]
"""
import argparse, json, os, subprocess, sys, urllib.request

BASE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
DATA_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                        "KirraWatchAgent")
CONFIG = os.path.join(DATA_DIR, "kirrawatch-agent.json")
OLD_CONFIG = os.path.join(BASE, "kirrawatch-agent.json")  # legacy, migrated
TASK = "KirraWatch Agent"

def write_config(server, token, interval=5):
    # Upgrade-safe: preserve existing server/token/settings when blank.
    old = {}
    for path in (CONFIG, OLD_CONFIG):  # ProgramData first, legacy fallback
        try:
            with open(path) as f: old = json.load(f)
            if old: break
        except Exception: pass
    cfg = dict(old)
    cfg.update({"server": (server or old.get("server", "")).rstrip("/"),
                "token": token or old.get("token", ""),
                "interval_minutes": old.get("interval_minutes", interval),
                "watch_files": old.get("watch_files", [r"C:\Windows\System32\drivers\etc\hosts"]),
                "verify_tls": old.get("verify_tls", True)})
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = CONFIG + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CONFIG)
    return cfg

def existing_server():
    for path in (CONFIG, OLD_CONFIG):
        try:
            with open(path) as f:
                s = json.load(f).get("server", "")
            if s: return s
        except Exception: pass
    return "http://192.168.11.29:8767"

def start_tray():
    tray = os.path.join(BASE, "KirraWatchAgentTray.ps1")
    if os.path.exists(tray):
        subprocess.Popen(["powershell.exe", "-NoProfile", "-ExecutionPolicy",
                          "Bypass", "-WindowStyle", "Hidden", "-File", tray],
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

def test_connection(server, token):
    req = urllib.request.Request(server.rstrip("/") + "/api/agent/heartbeat",
        data=b'{"device":"setup-test","events":[]}', method="POST",
        headers={"Content-Type": "application/json", "X-KirraWatch-Token": token})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status

EXECUTOR_TASK = "KirraWatch Patch Executor"
def register_task():
    """Split privilege: reporter task (heartbeat/inventory) + separate
    SYSTEM patch-executor task (signed allowlisted jobs only, sample plan
    mode until a named test device enables real patching)."""
    exe = os.path.join(BASE, "KirraWatchAgent.exe")
    cmd = ["schtasks", "/Create", "/TN", TASK, "/SC", "ONSTART", "/RU", "SYSTEM",
           "/RL", "HIGHEST", "/F", "/TR", f'"{exe}" --config "{CONFIG}" --loop']
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    subprocess.run(["schtasks", "/Run", "/TN", TASK], capture_output=True, text=True)
    cmd = ["schtasks", "/Create", "/TN", EXECUTOR_TASK, "/SC", "ONSTART", "/RU", "SYSTEM",
           "/RL", "HIGHEST", "/F", "/TR", f'"{exe}" --windows-patch-plan']
    subprocess.run(cmd, capture_output=True, text=True)  # sample: plan only, patches nothing

def gui():
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk(); root.title("KirraWatch Agent Setup — KirraSync AU")
    root.geometry("520x300"); root.configure(bg="#2b1055")
    tk.Label(root, text="KirraWatch Agent", font=("Segoe UI", 18, "bold"),
             fg="#f5c542", bg="#2b1055").pack(pady=(16, 2))
    tk.Label(root, text="Enterprise-grade SIEM / SOC, simplified · KirraSync AU",
             fg="#ffffff", bg="#2b1055").pack(pady=(0, 14))
    server = tk.StringVar(value=existing_server()); token = tk.StringVar()
    for label, var, show in [("KirraWatch server address", server, ""),
                             ("Agent token (from portal → Integrations)", token, "*")]:
        tk.Label(root, text=label, fg="#ffffff", bg="#2b1055").pack(anchor="w", padx=40)
        tk.Entry(root, textvariable=var, show=show, width=56).pack(padx=40, pady=(2, 10))
    status = tk.Label(root, text="", fg="#f5c542", bg="#2b1055", wraplength=440)
    status.pack(pady=4)
    def save(test_only=False):
        if not server.get().strip() or not token.get().strip():
            messagebox.showwarning("KirraWatch", "Enter server address and token."); return
        try:
            code = test_connection(server.get().strip(), token.get().strip())
            if test_only:
                status.config(text=f"Connection OK (HTTP {code})."); return
            write_config(server.get().strip(), token.get().strip())
            register_task(); start_tray()
            status.config(text=f"Saved to {CONFIG}. Agent started, tray icon "
                               "starting (check ^ overflow) — check the portal.")
        except Exception as e:
            status.config(text=f"Failed: {e}")
    tk.Button(root, text="Test connection", command=lambda: save(True)).pack(side="left", padx=(120, 8), pady=10)
    tk.Button(root, text="Save & start agent", command=save).pack(side="left", pady=10)
    root.mainloop()

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--server"); ap.add_argument("--token")
    ap.add_argument("--no-task", action="store_true"); a = ap.parse_args()
    if a.server and a.token:
        write_config(a.server, a.token)
        if not a.no_task: register_task()
        print("KirraWatch Agent configured.")
    else:
        gui()
