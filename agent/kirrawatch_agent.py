#!/usr/bin/env python3
"""KirraWatch Agent — lightweight direct-to-KirraWatch endpoint agent.

Windows / Linux / macOS, Python 3 standard library only.
Sends heartbeat + inventory, patch-pending, antivirus, firewall, recent
login and watched-file (FIM) evidence directly to KirraWatch
POST /api/agent/heartbeat with a shared token (X-KirraWatch-Token).
Use an https:// KirraWatch URL (KirraNAS/TLS reverse proxy) off-LAN;
http is accepted for trusted LAN only and warned about.

Config: kirrawatch-agent.json next to this file or --config:
{"server":"http://192.168.11.9:8767","token":"...","interval_minutes":5,
 "watch_files":["/etc/passwd"],"verify_tls":true}
Commands: --once --status --loop --tray (status GUI) --install-plan
"""
import argparse, getpass, hashlib, json, os, platform, shutil, socket, ssl
import subprocess, sys, time, urllib.request
from datetime import datetime, timezone

BASE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(BASE, "kirrawatch-agent-state.json")

def run(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                           text=True, timeout=timeout)
        return (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return f"({e})"

def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80)); ip = s.getsockname()[0]; s.close(); return ip
    except Exception:
        return socket.gethostbyname(socket.gethostname())

def inventory():
    total, used, free = shutil.disk_usage(os.path.abspath(os.sep))
    mem = ""
    if platform.system() == "Linux":
        for line in open("/proc/meminfo", errors="ignore"):
            if line.startswith("MemTotal"): mem = line.split()[1] + " kB"
    return {"hostname": socket.gethostname(), "os": platform.system(),
            "os_release": platform.release(), "os_version": platform.version()[:120],
            "arch": platform.machine(), "python": platform.python_version(),
            "user": getpass.getuser(), "ip": local_ip(),
            "disk_total_gb": round(total/1e9, 1), "disk_free_gb": round(free/1e9, 1),
            "memory": mem, "agent_version": "0.2.0"}

def patch_status():
    """Best-effort pending-update count. Honest: 'unknown' when the OS tool
    is missing or needs elevation — never invent a number."""
    system = platform.system()
    try:
        if system == "Linux" and shutil.which("apt"):
            out = run("apt list --upgradable 2>/dev/null | grep -c upgradable", 60)
            n = int(out.strip().splitlines()[-1])
            return n, f"{n} apt update(s) pending"
        if system == "Linux" and shutil.which("dnf"):
            out = run("dnf -q check-update 2>/dev/null | grep -cE '^[A-Za-z0-9]'", 60)
            n = int(out.strip().splitlines()[-1]); return n, f"{n} dnf update(s) pending"
        if system == "Darwin" and shutil.which("softwareupdate"):
            out = run("softwareupdate -l 2>&1", 90)
            n = out.count("* Label:")
            return n, f"{n} macOS update(s) pending" if n else "macOS up to date (softwareupdate)"
        if system == "Windows":
            out = run('powershell -NoProfile -Command "(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn"', 60)
            return None, f"Windows last hotfix: {out.strip()[:80] or 'unknown'} (pending count needs Windows Update API/elevation)"
    except Exception as e:
        return None, f"patch status unknown ({e})"
    return None, "patch status unknown (no supported updater found)"

def av_firewall():
    system = platform.system(); notes = []
    if system == "Windows":
        out = run('powershell -NoProfile -Command "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated | Format-List"', 60)
        notes.append("Defender: " + " ".join(out.split())[:200])
        out = run('powershell -NoProfile -Command "Get-NetFirewallProfile | Select-Object Name,Enabled | Format-Table -HideTableHeaders"', 60)
        notes.append("Firewall: " + " ".join(out.split())[:160])
    elif system == "Linux":
        if shutil.which("ufw"): notes.append("UFW: " + run("ufw status 2>/dev/null | head -1").strip())
        elif shutil.which("firewall-cmd"): notes.append("firewalld: " + run("firewall-cmd --state 2>/dev/null").strip())
        else: notes.append("Firewall: no ufw/firewalld found (nftables/iptables may still be active)")
        notes.append("Antivirus: " + ("ClamAV present" if shutil.which("clamscan") else "no ClamAV found"))
    elif system == "Darwin":
        notes.append("Firewall: " + run("/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate").strip()[:160])
        notes.append("Gatekeeper: " + run("spctl --status").strip()[:80])
    return "; ".join(n for n in notes if n)

def recent_logins():
    system = platform.system()
    if system in ("Linux", "Darwin"):
        out = run("who 2>/dev/null; last -n 5 2>/dev/null | head -5")
        return " ".join(out.split())[:300] or "no login data"
    out = run('powershell -NoProfile -Command "Get-WinEvent -FilterHashtable @{LogName=\'Security\';Id=4625} -MaxEvents 5 -ErrorAction SilentlyContinue | Select-Object TimeCreated | Format-Table -HideTableHeaders"', 60)
    return ("failed logons (4625): " + " ".join(out.split())[:200]) if out.strip() else "no failed-logon events readable (may need admin)"

def fim_events(watch_files):
    """Hash watched files; report added/modified/deleted vs last run."""
    try: state = json.load(open(STATE))
    except Exception: state = {}
    old = state.get("fim", {}); new = {}; events = []
    for path in watch_files or []:
        try:
            h = hashlib.sha256(open(path, "rb").read()).hexdigest()
        except Exception:
            h = ""
        new[path] = h
        if path in old and old[path] != h:
            kind = "deleted/unreadable" if not h else "modified"
            events.append({"kind": "fim", "severity": 7,
                           "message": f"Watched file {kind}: {path}"})
        elif path not in old and h:
            events.append({"kind": "fim", "severity": 3,
                           "message": f"Now watching file (baseline): {path}"})
    state["fim"] = new
    try: json.dump(state, open(STATE, "w"), indent=2)
    except Exception: pass
    return events

def collect(cfg):
    inv = inventory()
    pending, patch_msg = patch_status()
    events = []
    if pending:
        events.append({"kind": "patch", "severity": 6 if pending < 20 else 8,
                       "message": f"Patch pending on {inv['hostname']}: {patch_msg}"})
    av = av_firewall()
    if re_search_bad(av):
        events.append({"kind": "antivirus", "severity": 8,
                       "message": f"Antivirus/firewall warning on {inv['hostname']}: {av}"})
    events += fim_events(cfg.get("watch_files"))
    return {"kirrawatch_agent": 1, "kind": "heartbeat",
            "hostname": inv["hostname"], "ip": inv["ip"],
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "message": (f"Heartbeat {inv['hostname']} ({inv['os']} {inv['os_release']}, "
                        f"user {inv['user']}, disk free {inv['disk_free_gb']} GB) — "
                        f"{patch_msg}; {av}; logins: {recent_logins()}"),
            "inventory": inv, "patch_pending": pending, "events": events}

def re_search_bad(text):
    t = text.lower()
    return any(x in t for x in ("antivirusenabled : false", "realtimeprotectionenabled : false",
                                "status: inactive", "firewall is disabled", "assessments disabled"))

def send(cfg, payload):
    url = cfg["server"].rstrip("/") + "/api/agent/heartbeat"
    if url.startswith("http://"):
        print("WARNING: http (no TLS) — trusted LAN only. Use https via KirraNAS/TLS proxy off-LAN.", file=sys.stderr)
    ctx = ssl.create_default_context(cafile=cfg.get("ca_bundle") or None) if cfg.get("verify_tls", True) else ssl._create_unverified_context()
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 "X-KirraWatch-Token": cfg.get("token", "")})
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read() or b"{}")

def tray(cfg):
    """Simple status GUI (tkinter). Tray icon needs pystray — roadmap; this
    window shows status and Send-now, and minimises to taskbar/dock."""
    import tkinter as tk
    root = tk.Tk(); root.title("KirraWatch Agent"); root.geometry("460x300")
    label = tk.Label(root, text="KirraWatch Agent\nDirect heartbeat to KirraWatch", justify="left")
    label.pack(padx=16, pady=12, anchor="w")
    status = tk.Label(root, text="Not sent yet", justify="left", wraplength=420)
    status.pack(padx=16, anchor="w")
    def do_send():
        try:
            payload = collect(cfg); resp = send(cfg, payload)
            status.config(text=f"Sent {payload['ts']}\nServer: {resp}")
        except Exception as e:
            status.config(text=f"Send failed: {e}")
    tk.Button(root, text="Send heartbeat now", command=do_send).pack(pady=10)
    tk.Button(root, text="Minimise", command=root.iconify).pack()
    root.mainloop()

INSTALL_PLAN = """KirraWatch Agent — sample installer plan (not a signed release yet)
1. KirraWatch Integrations -> Generate agent token (shown once).
2. Windows: agent\\install-windows.ps1 -Server https://HOST:8767 -Token TOKEN
   (copies to Program Files, Scheduled Task at logon + every 5 min, tray GUI optional)
3. Linux: sudo agent/install-linux.sh https://HOST:8767 TOKEN
   (systemd service kirrawatch-agent, config /etc/kirrawatch-agent.json chmod 600)
4. macOS: agent/install-macos.sh https://HOST:8767 TOKEN
   (LaunchAgent, config ~/Library/Application Support/KirraWatch/)
5. Verify: Overview shows KirraWatch Agent source card, device = hostname.
Roadmap: signed MSI/PKG/DEB, auto-update, pystray tray icon, per-agent tokens."""

def main():
    ap = argparse.ArgumentParser(description="KirraWatch Agent")
    ap.add_argument("--config", default=os.path.join(BASE, "kirrawatch-agent.json"))
    ap.add_argument("--server"); ap.add_argument("--token")
    ap.add_argument("--once", action="store_true"); ap.add_argument("--loop", action="store_true")
    ap.add_argument("--status", action="store_true"); ap.add_argument("--tray", action="store_true")
    ap.add_argument("--install-plan", action="store_true")
    ap.add_argument("--version", action="store_true")
    ap.add_argument("--windows-patch-plan", action="store_true",
                    help="print SAMPLE Windows Update/winget dry-run plan (mock, patches nothing)")
    a = ap.parse_args()
    if a.version:
        print("KirraWatch Agent 0.2.0"); return
    if a.windows_patch_plan:
        total, used, free = shutil.disk_usage(os.path.abspath(os.sep))
        print(json.dumps({"sample": True, "device": socket.gethostname(),
          "agent": f"KirraWatch Agent — {socket.gethostname()}",
          "disk_free_gb": round(free/1e9, 1),
          "note": "SAMPLE plan only — signed allowlisted jobs, SYSTEM executor split from reporter, restore point first, reboot separate. Nothing patched.",
          "scopes": {"security": "Windows Update security KBs", "all": "Windows Update all",
                     "apps": "winget app updates (separate consent)"}}, indent=2)); return
    if a.install_plan:
        print(INSTALL_PLAN); return
    cfg = {}
    if os.path.exists(a.config):
        cfg = json.load(open(a.config))
    if a.server: cfg["server"] = a.server
    if a.token: cfg["token"] = a.token
    cfg.setdefault("server", "http://127.0.0.1:8767")
    cfg.setdefault("interval_minutes", 5)
    if a.status:
        print(json.dumps(collect(cfg), indent=2)); return
    if a.tray:
        tray(cfg); return
    while True:
        payload = collect(cfg)
        print(send(cfg, payload))
        if not a.loop: break
        time.sleep(max(60, int(cfg["interval_minutes"]) * 60))

if __name__ == "__main__":
    main()
