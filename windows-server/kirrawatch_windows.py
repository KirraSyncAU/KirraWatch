#!/usr/bin/env python3
"""KirraWatch for Windows — native GUI installer sample (no Docker, no WSL).

One executable, several modes (PyInstaller onefile on Rasel's desktop):
  (no args) / --wizard   GUI setup wizard (tkinter, stdlib only)
  --check                print readiness checks (Windows/RAM/disk/ports)
  --plan                 print the install plan, change nothing
  --install              apply plan (Windows + admin only; used by wizard)
  --service-run          run the KirraWatch server (Windows service / console)
  --status               service + portal health in plain English
  --backup               zip config + database + TLS into the data folder
  --wsl-plan             optional advanced WSL guided plan (not default)

Sample/mock on non-Windows: checks/plan/config/backup logic is real and
tested; service/firewall commands are only executed on Windows as admin.
No token/password is baked in. Admin password is hashed (PBKDF2, same
format as app.py) and never stored or logged in plain text.
Credit: Concept, idea and project management — Rasel Mahmud. MIT.
"""
import argparse, hashlib, json, os, platform, secrets, shutil, socket
import subprocess, sys, time, urllib.request, zipfile

VERSION = "0.5.3"
SERVICE = "KirraWatchServer"
DISPLAY = "KirraWatch Server"
DEFAULT_INSTALL = r"C:\Program Files\KirraWatch"
DEFAULT_DATA = r"C:\ProgramData\KirraWatch"
# label, port, protocol, default ticked, plain English
PORTS = [
    ("portal", 8767, "TCP", True, "Web portal (browsers redirect to HTTPS)"),
    ("https", 9443, "TCP", True, "Secure web portal (HTTPS, own CA)"),
    ("syslog", 5514, "UDP+TCP", True, "Firewall/router/server syslog"),
    ("netflow", 2055, "UDP", True, "NetFlow / IPFIX traffic flow"),
    ("sflow", 6343, "UDP", True, "sFlow sampled traffic flow"),
    ("snmp", 1162, "UDP", True, "SNMP traps (device status)"),
]
MIN_RAM_GB, MIN_DISK_GB = 2, 2


def is_windows():
    return sys.platform.startswith("win")


def hash_password(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000).hex()
    return f"pbkdf2${salt}${h}"


def _ram_gb():
    try:
        if is_windows():
            import ctypes
            class MS(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            ms = MS(); ms.dwLength = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
            return round(ms.ullTotalPhys / 1e9, 1)
        return round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 1e9, 1)
    except Exception:
        return None


def _port_free(port, proto="TCP"):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == "TCP" else socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port)); s.close(); return True
    except OSError:
        return False


def run_checks(install_dir=DEFAULT_INSTALL, data_dir=DEFAULT_DATA, probe=_port_free):
    """Readiness checks. Returns list of dicts: name, ok, detail (plain English)."""
    checks = []
    win = is_windows()
    checks.append({"name": "Windows", "ok": win,
                   "detail": platform.platform() if win else
                   f"Not Windows ({platform.system()}) — sample/plan mode only, nothing will be installed here."})
    ram = _ram_gb()
    checks.append({"name": "Memory (RAM)", "ok": bool(ram and ram >= MIN_RAM_GB),
                   "detail": f"{ram} GB found, {MIN_RAM_GB} GB minimum." if ram else "Could not read RAM."})
    anchor = data_dir if os.path.isdir(data_dir) else (os.path.splitdrive(data_dir)[0] + os.sep if win else "/")
    try:
        free = shutil.disk_usage(anchor).free / 1e9
        checks.append({"name": "Free disk space", "ok": free >= MIN_DISK_GB,
                       "detail": f"{free:.1f} GB free on {anchor}, {MIN_DISK_GB} GB minimum (logs grow — more is better)."})
    except Exception as e:
        checks.append({"name": "Free disk space", "ok": False, "detail": f"Could not check disk: {e}"})
    for label, port, proto, _d, plain in PORTS:
        free = probe(port, "TCP" if "TCP" in proto else "UDP")
        checks.append({"name": f"Port {port}/{proto} ({label})", "ok": free,
                       "detail": f"{plain}. " + ("Free." if free else
                       "Already in use — stop the other program or change the port in config.json after install.")})
    ssl_ok = bool(shutil.which("openssl"))
    checks.append({"name": "OpenSSL (for HTTPS certificate)", "ok": ssl_ok,
                   "detail": "Found — HTTPS portal with KirraWatch CA will be enabled." if ssl_ok else
                   "Not found — portal will start on HTTP (LAN only) and the wizard can install OpenSSL via winget, then restart the service for HTTPS."})
    checks.append({"name": "Docker / WSL", "ok": True,
                   "detail": "Not needed. Native Windows service — no Docker, no Linux experience required."})
    return checks


def firewall_commands(selected):
    """netsh commands, LAN scope only (LocalSubnet), never internet-wide."""
    cmds = []
    for label, port, proto, _d, plain in PORTS:
        if label not in selected:
            continue
        for p in (["UDP", "TCP"] if proto == "UDP+TCP" else [proto]):
            name = f"KirraWatch {label} {port}/{p} (LAN only)"
            cmds.append(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
            cmds.append(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}",
                         "dir=in", "action=allow", f"protocol={p}", f"localport={port}",
                         "remoteip=LocalSubnet", "profile=private,domain",
                         f"description=KirraWatch {plain}. LAN only - never port-forward."])
    return cmds


def service_commands(exe, config_path, data_dir):
    binpath = f'"{exe}" --service-run --config "{config_path}" --data "{data_dir}"'
    return [
        ["sc.exe", "stop", SERVICE],
        ["sc.exe", "delete", SERVICE],
        ["sc.exe", "create", SERVICE, f"binPath= {binpath}", "start= auto",
         f"DisplayName= {DISPLAY}"],
        ["sc.exe", "description", SERVICE,
         "KirraWatch — monitor any firewall, router or server log in plain English. LAN only."],
        ["sc.exe", "failure", SERVICE, "reset= 86400", "actions= restart/10000/restart/30000/restart/60000"],
        ["sc.exe", "start", SERVICE],
    ]


def build_config(data_dir, admin_user="admin", admin_password="", https=True):
    """config.json for the Windows install. Data/db/TLS live in data_dir so
    upgrades (replace program files) preserve everything."""
    cfg = {
        "web_port": 8767, "syslog_port": 5514, "syslog_udp": True, "syslog_tcp": True,
        "db_path": os.path.join(data_dir, "kirrawatch.db"), "retention_days": 30,
        "webhook_url": "",
        "auth": {"username": admin_user.strip() or "admin",
                 "password_hash": hash_password(admin_password) if admin_password else ""},
        "agent": {"token": "", "heartbeat_minutes": 5},
        "tls": {"enabled": bool(https), "https_port": 9443, "hostname": "kirrawatch.local",
                "cert_dir": os.path.join(data_dir, "tls"), "extra_sans": []},
        "security": {"session_hours": 12, "require_2fa": False, "require_mfa_privileged": False},
        "netflow_port": 2055, "netflow_enabled": True, "netflow_flush_seconds": 15,
        "ingestion": {"allowed_sources": [], "rate_limit_per_minute": 6000,
                      "max_message_bytes": 65536, "sflow_enabled": True, "sflow_port": 6343,
                      "snmp_trap_enabled": True, "snmp_trap_port": 1162, "api_token": ""},
        "windows_install": {"version": VERSION, "data_dir": data_dir,
                            "note": "Native Windows service. LAN only - never port-forward."},
    }
    return cfg


def install_plan(install_dir=DEFAULT_INSTALL, data_dir=DEFAULT_DATA,
                 selected=None, enrol_agent=True, exe=None):
    selected = selected if selected is not None else [p[0] for p in PORTS if p[3]]
    exe = exe or os.path.join(install_dir, "KirraWatchServer.exe")
    config_path = os.path.join(data_dir, "config.json")
    steps = [
        f"Create folders: {install_dir} (program) and {data_dir} (data — kept on upgrade/uninstall unless you choose delete).",
        "Write config.json in the data folder (admin login hashed, never plain text). Existing config is kept on upgrade.",
        f"Register Windows service '{DISPLAY}' (auto-start, restart on failure): {exe} --service-run",
        "Add Windows Firewall rules (LAN/LocalSubnet only, private/domain profile) for ticked ports: "
        + ", ".join(f"{p[1]}/{p[2]} {p[0]}" for p in PORTS if p[0] in selected) + ".",
        "Start the service and check health: http://127.0.0.1:8767/ must answer.",
        "Open the portal and finish setup: trust the KirraWatch CA, enable TOTP 2FA / passkey (Settings > Security).",
    ]
    if enrol_agent:
        steps.append("Enrol this PC as a KirraWatch Agent (OS Logs + health for this computer) using the agent token from the portal — token is pasted in the wizard, never baked in.")
    steps.append("Install tray app (Open KirraWatch / Status / Restart service / Logs / Update / Backup) and Start-menu shortcuts.")
    return {"install_dir": install_dir, "data_dir": data_dir, "exe": exe,
            "config_path": config_path, "selected_ports": selected,
            "enrol_agent": enrol_agent, "steps": steps,
            "firewall_commands": firewall_commands(selected),
            "service_commands": service_commands(exe, config_path, data_dir)}


def apply_install(plan, admin_user="admin", admin_password="", runner=subprocess.run):
    """Windows + admin only. Returns plain-English log lines."""
    if not is_windows():
        return ["Sample mode: not Windows — plan only, nothing installed. "
                "Run KirraWatchServer-Setup on the Windows PC."]
    log = []
    os.makedirs(plan["install_dir"], exist_ok=True)
    os.makedirs(plan["data_dir"], exist_ok=True)
    if os.path.exists(plan["config_path"]):
        log.append("Existing config.json found — kept (upgrade preserves data, admin, token).")
    else:
        cfg = build_config(plan["data_dir"], admin_user, admin_password,
                           https=bool(shutil.which("openssl")))
        with open(plan["config_path"], "w") as f:
            json.dump(cfg, f, indent=2)
        log.append("Wrote config.json (admin password hashed).")
        if not cfg["tls"]["enabled"]:
            log.append("OpenSSL not found: HTTPS off for now, HTTP LAN portal only. "
                       "Install OpenSSL (winget install ShiningLight.OpenSSL.Light), "
                       "set tls.enabled=true in config.json, restart the service.")
    for cmd in plan["firewall_commands"] + plan["service_commands"]:
        r = runner(cmd, capture_output=True, text=True)
        log.append(("OK  " if r.returncode == 0 else "note") + " " + " ".join(cmd[:4]) + " …")
    log.append("Health: " + health()["plain"])
    return log


def health(url="http://127.0.0.1:8767/", opener=None):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "KirraWatchTray"})
        with (opener or urllib.request.urlopen)(req, timeout=5) as resp:
            code = getattr(resp, "status", 200)
        return {"ok": code < 500, "plain": f"KirraWatch portal is answering ({url}, HTTP {code})."}
    except Exception as e:
        return {"ok": False, "plain": f"KirraWatch portal is not answering yet ({url}): {e}. "
                "Check the KirraWatch Server service in services.msc, then tray > Logs."}


def make_backup(data_dir, dest=None):
    """Zip config + db + tls (not logs cache). Returns path."""
    os.makedirs(data_dir, exist_ok=True)
    dest = dest or os.path.join(data_dir, "backups",
                                 "kirrawatch-backup-" + time.strftime("%Y%m%d-%H%M%S") + ".zip")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for name in ("config.json", "kirrawatch.db"):
            p = os.path.join(data_dir, name)
            if os.path.exists(p):
                z.write(p, name)
        tls = os.path.join(data_dir, "tls")
        if os.path.isdir(tls):
            for root, _d, files in os.walk(tls):
                for fn in files:
                    p = os.path.join(root, fn)
                    z.write(p, os.path.relpath(p, data_dir))
    return dest


def wsl_plan():
    """Optional advanced route — documented/sample only, NOT the default."""
    return [
        "OPTIONAL ADVANCED — WSL is not the default; native Windows install needs none of this.",
        "1. Check: open PowerShell, run `wsl --status`. If WSL is missing, the wizard offers:",
        "   `wsl --install -d Debian` (admin PowerShell), then REBOOT when Windows asks.",
        "2. After reboot, open Debian once, create the Linux user, then in Debian:",
        "   `curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraWatch/main/install.sh | sudo bash`",
        "3. Ports: WSL2 forwards localhost automatically; for LAN devices add Windows",
        "   Firewall rules (LocalSubnet only) + `netsh interface portproxy` for",
        "   8767/9443 TCP. UDP syslog/flow forwarding into WSL2 is unreliable —",
        "   another reason native is the default for a log receiver.",
        "4. Autostart: Task Scheduler task at logon running `wsl -d Debian -u root -- systemctl start kirrawatch`",
        "   (or enable systemd in /etc/wsl.conf). Keep the PC awake or logs will gap.",
        "5. Update/backup inside Debian like the Linux install; data lives in the WSL disk.",
    ]


def service_run(config_path, data_dir):
    """Run the real KirraWatch server (app.py bundled beside this file)."""
    here = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    for cand in (here, os.path.dirname(here), os.getcwd()):
        if os.path.exists(os.path.join(cand, "app.py")):
            sys.path.insert(0, cand); break
    os.makedirs(data_dir, exist_ok=True)
    if not os.path.exists(config_path):
        with open(config_path, "w") as f:
            json.dump(build_config(data_dir, https=bool(shutil.which("openssl"))), f, indent=2)
    import app as kirrawatch_app
    sys.argv = ["kirrawatch", "--config", config_path]
    kirrawatch_app.main()


# ---------------------------------------------------------------- GUI wizard
def wizard():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    root = tk.Tk(); root.title(f"KirraWatch for Windows {VERSION} — Setup")
    root.geometry("760x560"); root.minsize(680, 500)
    state = {"page": 0}
    hdr = tk.Label(root, text="KirraWatch — monitor any firewall, router or server log in plain English",
                   font=("Segoe UI", 13, "bold"), wraplength=720, justify="left")
    hdr.pack(anchor="w", padx=16, pady=(14, 2))
    sub = tk.Label(root, text="Native Windows service. No Docker, no WSL, no Linux experience needed. LAN only — never port-forward.",
                   wraplength=720, justify="left", fg="#444")
    sub.pack(anchor="w", padx=16)
    body = tk.Frame(root); body.pack(fill="both", expand=True, padx=16, pady=10)
    foot = tk.Frame(root); foot.pack(fill="x", padx=16, pady=12)
    install_dir = tk.StringVar(value=DEFAULT_INSTALL)
    data_dir = tk.StringVar(value=DEFAULT_DATA)
    admin_user = tk.StringVar(value="admin")
    admin_pw = tk.StringVar(); admin_pw2 = tk.StringVar()
    enrol = tk.BooleanVar(value=True)
    port_vars = {p[0]: tk.BooleanVar(value=p[3]) for p in PORTS}
    pages = []

    def page_checks():
        f = tk.Frame(body)
        tk.Label(f, text="1 · Checking this PC", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        txt = tk.Text(f, height=18, wrap="word"); txt.pack(fill="both", expand=True)
        for c in run_checks(install_dir.get(), data_dir.get()):
            txt.insert("end", f"{'✓' if c['ok'] else '⚠'} {c['name']}: {c['detail']}\n")
        txt.config(state="disabled"); return f

    def page_folders():
        f = tk.Frame(body)
        tk.Label(f, text="2 · Folders", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        for label, var in (("Install folder (program):", install_dir),
                           ("Data folder (config, database, certificates — kept on upgrade):", data_dir)):
            tk.Label(f, text=label).pack(anchor="w", pady=(10, 0))
            row = tk.Frame(f); row.pack(fill="x")
            tk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True)
            tk.Button(row, text="Browse…",
                      command=lambda v=var: v.set(filedialog.askdirectory() or v.get())).pack(side="left", padx=6)
        tk.Label(f, text="Upgrading? Keep the same data folder — admin, agents, cases and logs are preserved.",
                 wraplength=700, fg="#444").pack(anchor="w", pady=12)
        return f

    def page_admin():
        f = tk.Frame(body)
        tk.Label(f, text="3 · Admin login", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        tk.Label(f, text="Username (not case-sensitive; password is):").pack(anchor="w", pady=(10, 0))
        tk.Entry(f, textvariable=admin_user, width=32).pack(anchor="w")
        tk.Label(f, text="Password (stored hashed, never plain text):").pack(anchor="w", pady=(10, 0))
        tk.Entry(f, textvariable=admin_pw, show="•", width=32).pack(anchor="w")
        tk.Label(f, text="Password again:").pack(anchor="w", pady=(10, 0))
        tk.Entry(f, textvariable=admin_pw2, show="•", width=32).pack(anchor="w")
        tk.Label(f, text="After install: Settings > Security — enable TOTP 2FA and/or passkey, trust the KirraWatch CA. "
                         "Existing install? Leave password blank to keep the current admin.",
                 wraplength=700, fg="#444").pack(anchor="w", pady=12)
        return f

    def page_firewall():
        f = tk.Frame(body)
        tk.Label(f, text="4 · Windows Firewall (LAN only)", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        tk.Label(f, text="Tick what this PC should receive. Rules allow your local network only (LocalSubnet, private/domain) — never the internet.",
                 wraplength=700, fg="#444").pack(anchor="w", pady=(0, 8))
        for label, port, proto, _d, plain in PORTS:
            tk.Checkbutton(f, variable=port_vars[label],
                           text=f"{port}/{proto} — {plain}").pack(anchor="w")
        tk.Checkbutton(f, variable=enrol,
                       text="Enrol this PC as a KirraWatch Agent (its OS Logs + health in the portal)").pack(anchor="w", pady=(12, 0))
        return f

    def page_install():
        f = tk.Frame(body)
        tk.Label(f, text="5 · Install", font=("Segoe UI", 11, "bold")).pack(anchor="w")
        txt = tk.Text(f, height=16, wrap="word"); txt.pack(fill="both", expand=True)
        plan = install_plan(install_dir.get(), data_dir.get(),
                            [k for k, v in port_vars.items() if v.get()], enrol.get())
        txt.insert("end", "\n".join(f"• {s}" for s in plan["steps"]) +
                   "\n\nUnsigned sample build: SmartScreen may warn — More info > Run anyway, "
                   "only for a build you made/trust.\n")
        def go():
            if admin_pw.get() != admin_pw2.get():
                messagebox.showerror("KirraWatch", "Passwords do not match."); return
            txt.insert("end", "\nInstalling…\n"); root.update()
            for line in apply_install(plan, admin_user.get(), admin_pw.get()):
                txt.insert("end", line + "\n"); root.update()
            txt.insert("end", "\nDone. Portal: http://127.0.0.1:8767/ (HTTPS https://kirrawatch.local:9443/ after CA trust). "
                              "Tray icon: Open / Status / Restart / Logs / Update / Backup.\n")
        tk.Button(f, text="Install KirraWatch service", command=go).pack(anchor="w", pady=8)
        tk.Button(f, text="Open portal", command=lambda: __import__("webbrowser").open("http://127.0.0.1:8767/")).pack(anchor="w")
        return f

    builders = [page_checks, page_folders, page_admin, page_firewall, page_install]
    back = tk.Button(foot, text="← Back"); nxt = tk.Button(foot, text="Next →")
    back.pack(side="left"); nxt.pack(side="right")
    tk.Label(foot, text="Concept, idea and project management — Rasel Mahmud · MIT",
             fg="#666").pack(side="left", padx=16)

    def show(i):
        state["page"] = max(0, min(i, len(builders) - 1))
        for w in body.winfo_children():
            w.destroy()
        builders[state["page"]]().pack(fill="both", expand=True)
        back.config(state="normal" if state["page"] else "disabled")
        nxt.config(text="Close" if state["page"] == len(builders) - 1 else "Next →")
    back.config(command=lambda: show(state["page"] - 1))
    nxt.config(command=lambda: root.destroy() if state["page"] == len(builders) - 1 else show(state["page"] + 1))
    show(0); root.mainloop()


def main(argv=None):
    ap = argparse.ArgumentParser(description="KirraWatch for Windows — native GUI installer sample")
    ap.add_argument("--wizard", action="store_true"); ap.add_argument("--check", action="store_true")
    ap.add_argument("--plan", action="store_true"); ap.add_argument("--install", action="store_true")
    ap.add_argument("--service-run", action="store_true"); ap.add_argument("--status", action="store_true")
    ap.add_argument("--backup", action="store_true"); ap.add_argument("--wsl-plan", action="store_true")
    ap.add_argument("--config", default=os.path.join(DEFAULT_DATA, "config.json"))
    ap.add_argument("--data", default=DEFAULT_DATA)
    ap.add_argument("--install-dir", default=DEFAULT_INSTALL)
    ap.add_argument("--admin-user", default="admin")
    args = ap.parse_args(argv)
    if args.check:
        for c in run_checks(args.install_dir, args.data):
            print(("OK  " if c["ok"] else "WARN") + f" {c['name']}: {c['detail']}")
    elif args.plan:
        plan = install_plan(args.install_dir, args.data)
        print(f"KirraWatch for Windows {VERSION} — install plan (nothing changed)")
        for s in plan["steps"]:
            print(" -", s)
        print("Firewall commands (LAN only):", len(plan["firewall_commands"]),
              "| Service commands:", len(plan["service_commands"]))
    elif args.install:
        plan = install_plan(args.install_dir, args.data)
        for line in apply_install(plan, args.admin_user):
            print(line)
    elif args.service_run:
        service_run(args.config, args.data)
    elif args.status:
        print(health()["plain"])
        if is_windows():
            r = subprocess.run(["sc.exe", "query", SERVICE], capture_output=True, text=True)
            print(r.stdout or r.stderr)
    elif args.backup:
        print("Backup written:", make_backup(args.data))
    elif args.wsl_plan:
        print("\n".join(wsl_plan()))
    else:
        wizard()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
