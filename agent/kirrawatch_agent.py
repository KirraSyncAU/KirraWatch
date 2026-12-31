#!/usr/bin/env python3
r"""KirraWatch Agent — lightweight direct-to-KirraWatch endpoint agent.

Windows / Linux / macOS, Python 3 standard library only.
Sends heartbeat + inventory, patch-pending, antivirus, firewall, recent
login and watched-file (FIM) evidence directly to KirraWatch
POST /api/agent/heartbeat with a shared token (X-KirraWatch-Token).
Use an https:// KirraWatch URL (KirraNAS/TLS reverse proxy) off-LAN;
http is accepted for trusted LAN only and warned about.

Config: %ProgramData%\KirraWatchAgent\kirrawatch-agent.json on Windows
(old Program Files config still read/migrated), next to this file
elsewhere, or --config:
{"server":"http://192.168.11.9:8767","token":"...","interval_minutes":5,
 "nas_url":"https://192.168.11.32:8768",
 "watch_files":["/etc/passwd"],"verify_tls":true}
Configure in the Watch Agent portal (tray -> Open Watch Agent portal
-> Configuration): Watch server + token test/save, KirraNAS address.
Commands: --once --status --loop --tray (status GUI) --portal (local web portal) --install-plan
"""
import argparse, getpass, hashlib, json, os, platform, re, shutil, socket, ssl
os.environ.setdefault("PYTHONUTF8", "1")  # emoji plan text must never hit cp1252 (Rasel 31 Dec)
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
import subprocess, sys, time, urllib.request
from datetime import datetime, timezone

BASE = os.path.dirname(os.path.abspath(
    sys.executable if getattr(sys, "frozen", False) else __file__))
# Windows: config/state/pause live in ProgramData, NOT Program Files
# (standard users cannot write Program Files -> setup GUI Permission
# denied, tray Pause failed). Installer creates the folder users-modify.
DATA_DIR = (os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                         "KirraWatchAgent")
            if platform.system() == "Windows" else BASE)
STATE = os.path.join(DATA_DIR, "kirrawatch-agent-state.json")
def default_config():
    new = os.path.join(DATA_DIR, "kirrawatch-agent.json")
    old = os.path.join(BASE, "kirrawatch-agent.json")
    # Prefer ProgramData; fall back to legacy Program Files config until
    # setup/installer migrates it (never lose server/token on upgrade).
    return new if os.path.exists(new) or not os.path.exists(old) else old

def run(cmd, timeout=20):
    try:
        r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True,
                           text=True, encoding="utf-8", errors="replace", timeout=timeout)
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
        for line in open("/proc/meminfo", encoding="utf-8", errors="ignore"):
            if line.startswith("MemTotal"): mem = line.split()[1] + " kB"
    return {"hostname": socket.gethostname(), "os": platform.system(),
            "os_release": platform.release(), "os_version": platform.version()[:120],
            "arch": platform.machine(), "python": platform.python_version(),
            "user": getpass.getuser(), "ip": local_ip(),
            "disk_total_gb": round(total/1e9, 1), "disk_free_gb": round(free/1e9, 1),
            "memory": mem, "agent_version": "0.6.2"}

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
    try: state = json.load(open(STATE, encoding="utf-8-sig"))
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
    try: json.dump(state, open(STATE, "w", encoding="utf-8"), indent=2)
    except Exception: pass
    return events


# --- OS Logs capture (Windows/Linux/macOS live; mobile import-only) ---
WINDOWS_OS_CHANNELS = ["Security", "System", "Application", "Setup",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-WindowsUpdateClient/Operational"]
QUEUE = os.path.join(BASE, "kirrawatch-agent-os-queue.json")

def _scrub(text):
    t = str(text or "")
    t = re.sub(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key)\s*[:=]\s*\S+", r"\1=••••", t)
    return re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}", "Bearer ••••", t)[:4000]

def _state():
    try: return json.load(open(STATE, encoding="utf-8-sig"))
    except Exception: return {}

def _save_state(state):
    try: json.dump(state, open(STATE, "w", encoding="utf-8"), indent=2)
    except Exception: pass

def _os_event(os_kind, channel, code, subsystem, message, user="", record_id="", ts=""):
    return {"os": os_kind, "channel": channel, "event_id": str(code or ""),
            "subsystem": subsystem or "", "message": _scrub(message),
            "user": user or "", "record_id": str(record_id or ""), "ts": ts or ""}

def collect_windows_os_logs(cfg, state):
    """Get-WinEvent per channel, bookmark = last RecordId per channel."""
    marks = state.setdefault("os_bookmarks", {}); events = []
    per = max(5, int(cfg.get("os_logs_max_events", 200)) // max(1, len(WINDOWS_OS_CHANNELS)))
    for channel in cfg.get("os_logs_channels") or WINDOWS_OS_CHANNELS:
        last = int(marks.get(channel) or 0)
        ps = ("Get-WinEvent -FilterHashtable @{LogName='%s'} -MaxEvents %d -ErrorAction SilentlyContinue | "
              "Where-Object {$_.RecordId -gt %d} | Sort-Object RecordId | "
              "Select-Object RecordId,Id,ProviderName,TimeCreated,Message | ConvertTo-Json -Compress"
              % (channel.replace("'", "''"), per, last))
        out = run('powershell -NoProfile -Command "%s"' % ps.replace('"', '\"'), 60)
        try: rows = json.loads(out)
        except Exception: continue
        if isinstance(rows, dict): rows = [rows]
        for r in rows or []:
            rid = int(r.get("RecordId") or 0)
            events.append(_os_event("windows", channel, r.get("Id"), r.get("ProviderName"),
                                    r.get("Message") or "", record_id=f"{channel}:{rid}",
                                    ts=str(r.get("TimeCreated") or "")))
            if rid > last: marks[channel] = rid
    return events

def collect_linux_os_logs(cfg, state):
    """journald JSON with cursor bookmark; auth.log tail fallback."""
    events = []; limit = int(cfg.get("os_logs_max_events", 200))
    if shutil.which("journalctl"):
        cursor = state.get("journal_cursor", "")
        cmd = ["journalctl", "-o", "json", "-n", str(limit), "--no-pager"]
        if cursor: cmd += ["--after-cursor", cursor]
        out = run(cmd, 60)
        for line in out.splitlines():
            try: r = json.loads(line)
            except Exception: continue
            if r.get("__CURSOR"): state["journal_cursor"] = r["__CURSOR"]
            unit = r.get("_SYSTEMD_UNIT") or r.get("SYSLOG_IDENTIFIER") or ""
            events.append(_os_event("linux", unit or "journald", r.get("PRIORITY", ""),
                unit, r.get("MESSAGE") or "", user=r.get("_USERNAME") or "",
                record_id=r.get("__CURSOR", "")[:64]))
        if events: return events[-limit:]
    for path in ("/var/log/auth.log", "/var/log/secure"):
        if os.path.exists(path):
            key = "offset:" + path; offset = int(state.get(key) or 0)
            try:
                with open(path, encoding="utf-8", errors="ignore") as f:
                    f.seek(0, 2)
                    if offset > f.tell(): offset = 0
                    f.seek(offset); lines = f.readlines()[-limit:]
                    state[key] = f.tell()
            except Exception: lines = []
            return [_os_event("linux", "auth", "", "sshd/sudo", ln.strip(),
                              record_id=hashlib.sha256(ln.encode()).hexdigest()[:24]) for ln in lines if ln.strip()]
    return events

def collect_macos_os_logs(cfg, state):
    """Unified Log ndjson sample/live: log show --style ndjson.
    Apple may redact private values as <private> — kept as-is, noted in portal."""
    minutes = int(cfg.get("os_logs_interval_minutes", cfg.get("interval_minutes", 5)))
    out = run(["log", "show", "--style", "ndjson", "--last", f"{max(1, minutes)}m",
               "--predicate", 'eventType == logEvent AND (subsystem CONTAINS "auth" OR '
               'subsystem CONTAINS "install" OR subsystem CONTAINS "network" OR '
               'process == "sshd" OR process == "sudo" OR messageType >= 16)'], 90)
    events = []
    for line in out.splitlines():
        try: r = json.loads(line)
        except Exception: continue
        events.append(_os_event("macos", r.get("subsystem") or "unified-log", "",
            r.get("subsystem") or r.get("processImagePath") or "",
            r.get("eventMessage") or line, ts=r.get("timestamp") or "",
            record_id=hashlib.sha256(line.encode()).hexdigest()[:24]))
        if len(events) >= int(cfg.get("os_logs_max_events", 200)): break
    return events

def collect_os_logs(cfg):
    if not cfg.get("os_logs_enabled", True): return []
    state = _state(); system = platform.system()
    try:
        if system == "Windows": events = collect_windows_os_logs(cfg, state)
        elif system == "Linux": events = collect_linux_os_logs(cfg, state)
        elif system == "Darwin": events = collect_macos_os_logs(cfg, state)
        else: events = []
    except Exception as e:
        events = [_os_event(system.lower(), "agent", "", "kirrawatch-agent",
                            f"OS log capture failed: {e}")]
    _save_state(state)
    return events[:int(cfg.get("os_logs_max_events", 200))]

def _queue_load():
    try: return json.load(open(QUEUE, encoding="utf-8-sig"))
    except Exception: return []

def _queue_save(items):
    try: json.dump(items[-1000:], open(QUEUE, "w", encoding="utf-8"))
    except Exception: pass

def _os_chunks(events, max_events=50, max_bytes=262144):
    """Split OS logs into small batches (Rasel log 31 Dec: 223 events in
    one payload -> WinError 10053 connection aborted, endless retry).
    50 events / ~256KB per POST, long messages truncated."""
    chunk, size = [], 0
    for ev in events:
        ev = dict(ev)
        if len(str(ev.get("message", ""))) > 2000:
            ev["message"] = str(ev["message"])[:2000] + " …[truncated]"
        n = len(json.dumps(ev).encode())
        if chunk and (len(chunk) >= max_events or size + n > max_bytes):
            yield chunk; chunk, size = [], 0
        chunk.append(ev); size += n
    if chunk:
        yield chunk

def send_os_logs(cfg, events=None, _sleep=time.sleep):
    """POST /api/agent/os-logs in small batches with retry/backoff.
    Partial progress kept: only unsent events stay queued (cap 1000,
    deduped). Failure sets exponential next-retry in state so the loop
    does not hammer an unreachable/aborting server."""
    state = _state()
    now = time.time()
    if events is None and float(state.get("os_logs_next_retry_at") or 0) > now:
        queued = _queue_load()
        wait = int(float(state["os_logs_next_retry_at"]) - now)
        return {"ok": False, "queued": len(queued), "backoff_seconds": wait,
                "plain": f"OS logs backing off — {len(queued)} event(s) queued, "
                         f"next retry in ~{max(1, wait // 60)} min. Heartbeat/inventory unaffected."}
    queued = _queue_load()
    seen, batch_all = set(), []
    for ev in queued + list(events if events is not None else collect_os_logs(cfg)):
        key = (str(ev.get("channel", "")), str(ev.get("record_id", "")),
               str(ev.get("ts", "")), str(ev.get("message", ""))[:80])
        if key in seen:
            continue
        seen.add(key); batch_all.append(ev)
    batch_all = batch_all[-1000:]
    if not batch_all:
        return {"ok": True, "stored": 0, "plain": "No new OS log events."}
    url = cfg["server"].rstrip("/") + "/api/agent/os-logs"
    ctx = ssl.create_default_context(cafile=cfg.get("ca_bundle") or None) if cfg.get("verify_tls", True) else ssl._create_unverified_context()
    sent, batches, last_err = 0, 0, ""
    remaining = list(batch_all)
    for chunk in _os_chunks(batch_all,
                            int(cfg.get("os_logs_batch_events", 50)),
                            int(cfg.get("os_logs_batch_bytes", 262144))):
        payload = {"device": socket.gethostname(),
                   "os": {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}.get(platform.system(), "other"),
                   "events": chunk}
        data = json.dumps(payload).encode()
        ok = False
        for attempt, delay in enumerate((0, 2, 5, 15)):
            if delay:
                _sleep(delay)
            try:
                req = urllib.request.Request(url, data=data,
                    headers={"Content-Type": "application/json",
                             "X-KirraWatch-Token": cfg.get("token", "")})
                with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
                    json.loads(r.read() or b"{}")
                ok = True; break
            except Exception as e:
                last_err = str(e)
        if not ok:
            break
        sent += len(chunk); batches += 1
        remaining = remaining[len(chunk):]
        _queue_save(remaining)  # partial progress survives a crash
    if remaining:
        fails = int(state.get("os_logs_fail_count") or 0) + 1
        backoff = min(1800, 60 * (5 ** min(fails - 1, 3)))  # 1m,5m,25m,30m cap
        state["os_logs_fail_count"] = fails
        state["os_logs_next_retry_at"] = now + backoff
        _save_state(state); _queue_save(remaining)
        return {"ok": False, "sent": sent, "batches": batches,
                "queued": len(remaining), "error": last_err,
                "backoff_seconds": backoff,
                "plain": (f"OS logs: {sent} sent in {batches} batch(es), "
                          f"{len(remaining)} queued — server connection "
                          f"aborted/unreachable ({last_err}). Retrying in "
                          f"~{max(1, backoff // 60)} min, smaller batches. "
                          "Heartbeat/inventory still working.")}
    state["os_logs_fail_count"] = 0
    state.pop("os_logs_next_retry_at", None)
    _save_state(state); _queue_save([])
    return {"ok": True, "stored": sent, "sent": sent, "batches": batches,
            "queued": 0,
            "plain": f"OS logs sent: {sent} event(s) in {batches} small batch(es)."}

OS_LOGS_PLAN = """KirraWatch OS Logs — capability by OS (honest)
Windows: LIVE agent capture — Security/System/Application/Setup/PowerShell/
  Defender/Firewall/RDP/TaskScheduler/WindowsUpdate channels, RecordId bookmark.
Linux: LIVE agent capture — journald (cursor bookmark), auth/sudo/SSH/kernel/
  systemd/package/cron/firewall, auth.log offset fallback.
macOS: LIVE agent capture — Unified Log ndjson (log show/stream style),
  auth/install/crash/network; Apple may redact private values (<private>).
Android: IMPORT bugreport/logcat + device health only — sandbox blocks live
  whole-system log streaming for normal apps (MDM/work profile may add more).
iOS: IMPORT sysdiagnose/logarchive text/ndjson + device health only — no
  background system-log agent is allowed by iOS.
All: bookmark/offset dedupe, offline queue capped, rate limit per cycle,
  privacy scrub of password/token values, plain-English portal timeline."""



# --- Installed-apps inventory: suggest unused/rubbish, user confirms ---
# KirraWatch NEVER auto-uninstalls. Agent only lists; portal scores with
# reasons and a person decides Keep/Ignore/Review later/Remove confirmed.
def _startup_names():
    """casefold name -> original entry name (for startup toggle jobs)."""
    names={}; system=platform.system()
    try:
        if system=="Windows":
            out=run('powershell -NoProfile -Command "Get-CimInstance Win32_StartupCommand | Select-Object -ExpandProperty Name"',60)
            names={x.strip().casefold():x.strip() for x in out.splitlines() if x.strip()}
        elif system=="Linux":
            for d in (os.path.expanduser("~/.config/autostart"),"/etc/xdg/autostart"):
                if os.path.isdir(d):
                    for fn in os.listdir(d):
                        if fn.endswith(".desktop"): names[fn[:-8].casefold()]=fn[:-8]
        elif system=="Darwin":
            for d in (os.path.expanduser("~/Library/LaunchAgents"),"/Library/LaunchAgents"):
                if os.path.isdir(d):
                    for fn in os.listdir(d): names[fn.rsplit(".",1)[0].casefold()]=fn.rsplit(".",1)[0]
    except Exception:
        pass
    return names
def parse_winget_list(text):
    """Parse `winget list` table -> {normalised name: winget id}.
    Column positions come from the header row (Name / Id / Version)."""
    out={}; lines=[ln.rstrip() for ln in str(text or "").splitlines()]
    hdr=None
    for i,ln in enumerate(lines):
        if "Name" in ln and " Id" in ln and "Version" in ln:
            hdr=(i,ln.index("Name"),ln.index(" Id")+1,ln.index("Version")); break
    if not hdr: return out
    i,n0,i0,v0=hdr
    for ln in lines[i+1:]:
        if not ln.strip() or set(ln.strip())<=set("- "): continue
        if len(ln)<=i0: continue
        name=ln[n0:i0].strip(); wid=ln[i0:v0].strip() if len(ln)>v0 else ln[i0:].strip()
        wid=wid.split()[0] if wid.split() else ""
        if name and "." in wid and " " not in wid:
            out[name.casefold()]=wid
    return out
def winget_ids():
    """Real winget ids from `winget list` (Windows only, best effort)."""
    if platform.system()!="Windows" or not shutil.which("winget"): return {}
    try:
        out=run(["winget","list","--accept-source-agreements","--disable-interactivity"],45)
    except Exception:
        return {}
    return parse_winget_list(out)
def collect_installed_apps(cfg=None):
    """Best-effort installed apps: name/publisher/version/size/install date/
    last used where the OS honestly provides it/startup. Unknown stays blank."""
    cfg=cfg or {}; system=platform.system(); apps=[]; startup=_startup_names()
    try:
        if system=="Windows":
            ps=("Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
                "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | "
                "Where-Object {$_.DisplayName} | Select-Object DisplayName,Publisher,DisplayVersion,"
                "EstimatedSize,InstallDate,InstallLocation,UninstallString | ConvertTo-Json -Compress")
            out=run(["powershell","-NoProfile","-NonInteractive","-Command",ps],90)
            start=out.find("["); end=out.rfind("]")
            rows=json.loads(out[start:end+1]) if start>=0 and end>start else []
            if isinstance(rows,dict): rows=[rows]
            for r in rows or []:
                name=str(r.get("DisplayName") or "").strip()
                if not name: continue
                apps.append({"name":name,"publisher":str(r.get("Publisher") or ""),
                    "version":str(r.get("DisplayVersion") or ""),
                    "size_mb":round(float(r.get("EstimatedSize") or 0)/1024,1),
                    "install_date":str(r.get("InstallDate") or ""),"last_used":"",
                    "startup":name.casefold() in startup,
                    "startup_name":startup.get(name.casefold(),""),
                    "install_location":str(r.get("InstallLocation") or ""),
                    "uninstall_hint":"Windows Settings > Apps (or vendor uninstaller)"})
        elif system=="Linux":
            if shutil.which("dpkg-query"):
                out=run(["dpkg-query","-W","-f=${Package}\t${Version}\t${Installed-Size}\t${Maintainer}\n"],90)
                for ln in out.splitlines():
                    p=ln.split("\t")
                    if len(p)>=3 and p[0]:
                        apps.append({"name":p[0],"publisher":p[3] if len(p)>3 else "",
                            "version":p[1],"size_mb":round(float(p[2] or 0)/1024,1),
                            "install_date":"","last_used":"",
                            "startup":p[0].casefold() in startup,
                            "startup_name":startup.get(p[0].casefold(),""),
                            "uninstall_hint":"apt remove (admin, after user confirms)"})
            elif shutil.which("rpm"):
                out=run(["rpm","-qa","--queryformat","%{NAME}\t%{VERSION}\t%{SIZE}\t%{VENDOR}\n"],90)
                for ln in out.splitlines():
                    p=ln.split("\t")
                    if len(p)>=3 and p[0]:
                        apps.append({"name":p[0],"publisher":p[3] if len(p)>3 else "",
                            "version":p[1],"size_mb":round(float(p[2] or 0)/1048576,1),
                            "install_date":"","last_used":"",
                            "startup":p[0].casefold() in startup,
                            "startup_name":startup.get(p[0].casefold(),""),
                            "uninstall_hint":"dnf remove (admin, after user confirms)"})
            elif shutil.which("pacman"):
                for ln in run(["pacman","-Q"],60).splitlines():
                    p=ln.split()
                    if len(p)>=2:
                        apps.append({"name":p[0],"publisher":"","version":p[1],"size_mb":0,
                            "install_date":"","last_used":"",
                            "startup":p[0].casefold() in startup,
                            "startup_name":startup.get(p[0].casefold(),""),
                            "uninstall_hint":"pacman -R (admin, after user confirms)"})
        elif system=="Darwin":
            for base in ("/Applications",os.path.expanduser("~/Applications")):
                if not os.path.isdir(base): continue
                for fn in sorted(os.listdir(base)):
                    if not fn.endswith(".app"): continue
                    path=os.path.join(base,fn); name=fn[:-4]
                    try: mtime=datetime.fromtimestamp(os.path.getmtime(path),timezone.utc).date().isoformat()
                    except Exception: mtime=""
                    apps.append({"name":name,"publisher":"","version":"","size_mb":0,
                        "install_date":mtime,"last_used":"",
                        "startup":name.casefold() in startup,
                        "startup_name":startup.get(name.casefold(),""),
                        "install_location":path,
                        "uninstall_hint":"Drag app to Trash / vendor uninstaller (after user confirms)"})
    except Exception as e:
        return [{"name":"KirraWatch apps inventory error","publisher":"KirraWatch",
                 "version":"","size_mb":0,"install_date":"","last_used":"",
                 "startup":False,"uninstall_hint":str(e)[:200]}]
    # Attach real winget ids (Windows) so portal update/uninstall can
    # build a safe signed job without guessing from the display name.
    if system=="Windows":
        wids=winget_ids()
        for a in apps:
            wid=wids.get(a["name"].casefold(),"")
            if wid: a["winget_id"]=wid
    # Dedupe exact name+version, cap payload.
    seen=set(); out=[]
    for a in apps:
        k=(a["name"].casefold(),a["version"])
        if k in seen: continue
        seen.add(k); out.append(a)
    return out[:int(cfg.get("apps_max",1000))]
def send_apps(cfg, apps=None):
    url=cfg["server"].rstrip("/")+"/api/agent/apps"
    payload={"device":socket.gethostname(),
             "os":{"Windows":"windows","Linux":"linux","Darwin":"macos"}.get(platform.system(),"other"),
             "apps":apps if apps is not None else collect_installed_apps(cfg)}
    ctx=ssl.create_default_context(cafile=cfg.get("ca_bundle") or None) if cfg.get("verify_tls",True) else ssl._create_unverified_context()
    req=urllib.request.Request(url,data=json.dumps(payload).encode(),
        headers={"Content-Type":"application/json","X-KirraWatch-Token":cfg.get("token","")})
    with urllib.request.urlopen(req,timeout=30,context=ctx) as r:
        return json.loads(r.read() or b"{}")
APPS_PLAN="""KirraWatch Installed Apps — suggestions only, user confirms
Agent lists name/publisher/version/size/install date/last used (where OS
provides it)/start-up (+ entry name)/install location for Windows
(uninstall registry), Linux (dpkg/rpm/pacman) and macOS (/Applications).
Portal scores likely unused/rubbish with plain-English reasons +
reclaimable MB. KirraWatch NEVER auto-uninstalls: Keep / Ignore /
Review later / Remove confirmed, then uninstall in the OS before
imaging and re-run inventory. Row Action menu: Investigate, Create
Case, Search Events/OS Logs, Copy details, Check update, Update/
Uninstall/startup-toggle/open-location only with consent +
Confirm-it's-you as signed allowlisted sample jobs."""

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
    apps=[]
    if cfg.get("apps_inventory_enabled", True):
        state=_state(); last=float(state.get("apps_sent_at") or 0)
        if cfg.get("apps_force") or time.time()-last>86400:
            apps=collect_installed_apps(cfg)
            state["apps_sent_at"]=time.time(); _save_state(state)
    return {"kirrawatch_agent": 1, "installed_apps": apps, "kind": "heartbeat",
            "nas_url": cfg.get("nas_url", ""),
            "kirra_apps": {k: {"url": (v or {}).get("url",""), "enabled": bool((v or {}).get("enabled"))} for k, v in (cfg.get("apps") or {}).items()},
            "agent_roles": ["watch","nas","deploy","rescue","secure","backup","cloud"],
            "agent_version": "0.6.2",
            "interval_minutes": int(cfg.get("interval_minutes", 5)),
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


def notify_user(title, plain, technical=""):
    """Windows toast/tray popup + agent Log Viewer journal.
    Writes notification file the tray polls (balloon), tries native
    WinRT toast, appends plain+technical journal the portal shows."""
    row = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "title": title, "plain": plain, "technical": technical[:2000]}
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(os.path.join(DATA_DIR, "kirra-agent-notifications.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        with open(os.path.join(DATA_DIR, "kirrawatch-agent-portal-journal.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": row["ts"], "action": title,
                                "status": "completed", "plain": plain,
                                "technical": technical[:2000]}) + "\n")
    except Exception:
        pass
    if platform.system() == "Windows":
        try:
            esc = lambda x: str(x).replace("'", "''").replace("<", "").replace(">", "")
            ps = ("[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]|Out-Null;"
                  "$x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
                  f"$x.GetElementsByTagName('text')[0].AppendChild($x.CreateTextNode('{esc(title)}'))|Out-Null;"
                  f"$x.GetElementsByTagName('text')[1].AppendChild($x.CreateTextNode('{esc(plain)[:180]}'))|Out-Null;"
                  "$t=[Windows.UI.Notifications.ToastNotification]::new($x);"
                  "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Kirra Agent').Show($t)")
            subprocess.Popen(["powershell", "-NoProfile", "-Command", ps],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    return row

def _reboot_needed(out=""):
    if "3010" in str(out) or "restart required" in str(out).lower() or "reboot" in str(out).lower():
        return True
    if platform.system() == "Windows":
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-Command",
                "Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
            return "True" in (r.stdout or "")
        except Exception:
            return False
    return False


def run_postinstall_command(cmd):
    """Server-pushed Post-Install: run generated script (restore point
    first), report plain result. Windows only; honest elsewhere."""
    script=(cmd.get("script") or (cmd.get("payload") or {}).get("script") or "")
    if platform.system()!="Windows":
        return {"ok":False,"plain":"Post-Install pushed but this PC is not Windows — nothing applied."}
    if not script:
        return {"ok":False,"plain":"Post-Install command had no script — nothing applied."}
    try:
        os.makedirs(DATA_DIR,exist_ok=True)
        path=os.path.join(DATA_DIR,"post-install.ps1")
        open(path,"w",encoding="utf-8-sig").write(script)  # PS5.1 BOM
        _pol=(cmd.get("policy") or (cmd.get("payload") or {}).get("policy") or {})
        _who=cmd.get("requested_by") or _pol.get("requested_by") or "KirraWatch admin"
        _apps=[a.get("name") or a.get("id") for a in (_pol.get("patch_pick") or [])] or (["ALL apps"] if _pol.get("patch_apps") else [])
        _scope=_pol.get("scope") or ""
        _label={"patch":"Patch","remove":"Remove apps"}.get(_scope,"Post-Install / install")
        notify_user(f"Kirra Agent: {_label} started",
                    f"{_label} started on this PC, sent by {_who}."
                    + (f" Apps: {', '.join(_apps[:8])}." if _apps else "")
                    + " Restore point first. You can keep working.",
                    f"command_id={cmd.get('id')} scope={_scope} who={_who} apps={_apps}")
        r=subprocess.run(["powershell","-NoProfile","-ExecutionPolicy","Bypass",
                          "-File",path],capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=3600)
        ok=r.returncode==0
        out=(r.stdout or "")+(r.stderr or "")
        scope=((cmd.get("policy") or {}).get("scope") or
               ((cmd.get("payload") or {}).get("policy") or {}).get("scope") or "")
        label="Patch machine" if scope=="patch" else "Post-Install"
        result={"ok":ok,"plain":(label+" finished on this PC. " if ok
                else label+" failed on this PC. ")+out[-400:]}
        import re as _re
        m=_re.search(r"KIRRA-PATCH-REPORT patched=(\d+) failed-or-current=(\d+) total=(\d+)",out)
        if m:
            result.update({"patched":int(m.group(1)),"failed_or_current":int(m.group(2)),
                           "total":int(m.group(3))})
            result["plain"]=(f"Patch finished: {m.group(1)} patched, "
                             f"{m.group(2)} failed-or-current, {m.group(3)} total. "
                             "Report: logs\\patch-report.json")
        result["reboot_needed"]=_reboot_needed(out)
        result["actor"]=_who; result["apps"]=_apps; result["scope"]=_scope
        result["technical"]=out[-2000:]
        if result["reboot_needed"]:
            result["plain"]+=" Restart needed to finish — save work, then restart when ready."
        notify_user(f"Kirra Agent: {_label} {'done' if ok else 'failed'}",
                    result["plain"], f"command_id={cmd.get('id')} ok={ok} reboot={result['reboot_needed']} who={_who} apps={_apps}")
        return result
    except Exception as e:
        notify_user("Kirra Agent: command failed", f"Post-Install failed: {e}", str(e))
        return {"ok":False,"plain":f"Post-Install failed: {e}","technical":str(e)}

def handle_commands(cfg, resp):
    """Rescan requests from the portal, delivered in the heartbeat reply.
    Sends fresh apps inventory / OS logs now, then marks command done."""
    done=[]
    for cmd in (resp or {}).get("commands") or []:
        kind=str(cmd.get("kind") or "both")
        try:
            if kind=="postinstall":
                result=run_postinstall_command(cmd)
                url=cfg["server"].rstrip("/")+"/api/agent/command-done"
                ctx=ssl.create_default_context(cafile=cfg.get("ca_bundle") or None) if cfg.get("verify_tls",True) else ssl._create_unverified_context()
                req=urllib.request.Request(url,data=json.dumps(
                    {"command_id":cmd.get("id"),"device":socket.gethostname(),
                     "result":result}).encode(),
                    headers={"Content-Type":"application/json",
                             "X-KirraWatch-Token":cfg.get("token","")})
                with urllib.request.urlopen(req,timeout=20,context=ctx) as r:
                    r.read()
                done.append({"command_id":cmd.get("id"),"kind":kind,"ok":result.get("ok",False)})
                continue
            if kind in ("apps","both"):
                send_apps(cfg)
                state=_state(); state["apps_sent_at"]=time.time(); _save_state(state)
            if kind in ("oslogs","both"):
                send_os_logs(cfg)
            url=cfg["server"].rstrip("/")+"/api/agent/command-done"
            ctx=ssl.create_default_context(cafile=cfg.get("ca_bundle") or None) if cfg.get("verify_tls",True) else ssl._create_unverified_context()
            req=urllib.request.Request(url,data=json.dumps(
                {"command_id":cmd.get("id"),"device":socket.gethostname()}).encode(),
                headers={"Content-Type":"application/json",
                         "X-KirraWatch-Token":cfg.get("token","")})
            with urllib.request.urlopen(req,timeout=20,context=ctx) as r:
                r.read()
            done.append({"command_id":cmd.get("id"),"kind":kind,"ok":True})
        except Exception as e:
            done.append({"command_id":cmd.get("id"),"kind":kind,"ok":False,"error":str(e)})
    return done

def tray(cfg):
    """Status GUI (tkinter). Windows tray icon: KirraWatchAgentTray.ps1
    (logo, status/portal/pause/apps/update/restart/logs/uninstall,
    autostart at logon). Linux/macOS tray: see docs/TRAY-PLAN.md."""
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
OS Logs: Windows/Linux/macOS live capture; Android/iOS import+health only (sandbox).\nRoadmap: signed MSI/PKG/DEB, auto-update, pystray tray icon, per-agent tokens."""

def logs_paused(config_path=""):
    """Tray Pause logs: pause file next to config/install dir stops
    heartbeat/OS-log/apps sending until Resume. Status still works."""
    for base in [os.path.dirname(os.path.abspath(config_path)) if config_path else "",
                 DATA_DIR, BASE]:
        if base and os.path.exists(os.path.join(base,"kirrawatch-agent-paused.json")):
            return True
    return False

def main():
    ap = argparse.ArgumentParser(description="KirraWatch Agent")
    ap.add_argument("--config", default=default_config())
    ap.add_argument("--server"); ap.add_argument("--token")
    ap.add_argument("--nas-url", help="KirraNAS portal address, e.g. https://HOST:8768")
    ap.add_argument("--once", action="store_true"); ap.add_argument("--loop", action="store_true")
    ap.add_argument("--status", action="store_true"); ap.add_argument("--tray", action="store_true")
    ap.add_argument("--portal", action="store_true", help="local web portal 127.0.0.1:8782, tray opens browser")
    ap.add_argument("--install-plan", action="store_true")
    ap.add_argument("--version", action="store_true")
    ap.add_argument("--os-logs-once", action="store_true", help="capture + send OS logs once")
    ap.add_argument("--apps-once", action="store_true", help="send installed-apps inventory once (suggestions only, never uninstalls)")
    ap.add_argument("--apps-plan", action="store_true", help="print installed-apps capability")
    ap.add_argument("--os-logs-plan", action="store_true", help="print OS Logs capability by OS")
    ap.add_argument("--windows-patch-plan", action="store_true",
                    help="print SAMPLE Windows Update/winget dry-run plan (mock, patches nothing)")
    a = ap.parse_args()
    if a.version:
        print("Kirra Agent 0.6.2"); return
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
    if a.os_logs_plan:
        print(OS_LOGS_PLAN); return
    if a.apps_plan:
        print(APPS_PLAN); return
    cfg = {}
    if os.path.exists(a.config):
        cfg = json.load(open(a.config, encoding="utf-8-sig"))
    if a.server: cfg["server"] = a.server
    if a.token: cfg["token"] = a.token
    if a.nas_url: cfg["nas_url"] = a.nas_url
    cfg.setdefault("server", "http://127.0.0.1:8767")
    cfg.setdefault("nas_url", "")
    cfg.setdefault("interval_minutes", 5)
    if a.status:
        print(json.dumps(collect(cfg), indent=2)); return
    if logs_paused(a.config) and (a.os_logs_once or a.apps_once or a.once or a.loop):
        print(json.dumps({"paused":True,"plain":"Logs paused from tray icon — Resume logs to send again."})); return
    if a.os_logs_once:
        print(json.dumps(send_os_logs(cfg), indent=2)); return
    if a.apps_once:
        print(json.dumps(send_apps(cfg), indent=2)); return
    if a.portal:
        os.environ["KIRRA_AGENT_CONFIG"] = a.config
        import agent_portal; agent_portal.main([]); return
    if a.tray:
        tray(cfg); return
    while True:
        if logs_paused(a.config):
            print(json.dumps({"paused":True}))
            if not a.loop: break
            time.sleep(60); continue
        payload = collect(cfg)
        resp = send(cfg, payload)
        print(resp)
        print(handle_commands(cfg, resp))
        print(send_os_logs(cfg))
        if not a.loop: break
        time.sleep(max(60, int(cfg["interval_minutes"]) * 60))

if __name__ == "__main__":
    main()
