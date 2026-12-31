#!/usr/bin/env python3
"""KirraWatch Agent local web portal — tray opens browser (Rasel 31 Dec 2026).

Same SOP dashboard as KirraWatch server: top main menu, left content
submenu, floating dock, task/progress bar, visual cards/gauges, favicon,
theme selector, fixed status colours, beginner guides, Log Viewer
graphics + plain-English journal, Help -> About, loading skeleton +
timeout/Retry, in-app modals (no browser popups).
Local-only 127.0.0.1 by default, no login (this PC only). A test
server/LXC may explicitly set KIRRAWATCH_AGENT_PORTAL_HOST=0.0.0.0
(LAN only, no login — never port-forward). Tabs: Dashboard,
Post-Install, Patch Applications, Remove Apps, Patch, Status, Logs,
Help, Configuration (KirraWatch server + KirraNAS connection, agent
token test/save, check-in interval — Rasel 31 Dec 2026). The saved
token is never sent back to the browser.
Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
"""
import json, os, platform, socket, ssl, subprocess, sys, threading, time
os.environ.setdefault("PYTHONUTF8", "1")  # emoji plan text must never hit cp1252 (Rasel 31 Dec)
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
import urllib.error, urllib.parse, urllib.request, webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (HERE, ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import kirrawatch_agent as agent  # noqa: E402
try:
    import postinstall as _pi
except Exception:
    _pi = None

VERSION = "0.6.2"
PORT = int(os.environ.get("KIRRAWATCH_AGENT_PORTAL_PORT", "8782"))
HOST = os.environ.get("KIRRAWATCH_AGENT_PORTAL_HOST", "127.0.0.1")
JOURNAL = os.path.join(agent.DATA_DIR, "kirrawatch-agent-portal-journal.jsonl")
JOBS = {}


def journal(action, plain, status="completed"):
    row = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "action": action, "status": status, "plain": plain}
    try:
        os.makedirs(agent.DATA_DIR, exist_ok=True)
        with open(JOURNAL, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
    except Exception:
        pass
    return row


def journal_list(limit=100):
    try:
        rows = [json.loads(x) for x in open(JOURNAL, encoding="utf-8", errors="replace") if x.strip()]
    except Exception:
        rows = []
    return list(reversed(rows[-limit:]))


def cfg_load():
    cfg = {}
    path = os.environ.get("KIRRA_AGENT_CONFIG") or agent.default_config()
    if os.path.exists(path):
        try:
            cfg = json.load(open(path, encoding="utf-8-sig"))
        except Exception:
            cfg = {}
    cfg.setdefault("server", "http://127.0.0.1:8767")
    cfg.setdefault("nas_url", "")
    cfg.setdefault("interval_minutes", 5)
    cfg.setdefault("verify_tls", True)
    return cfg


def validate_url(value, label, required=True):
    """Plain http(s) URL, no embedded credentials (token goes in its
    own field, never in a URL). Returns (clean_url, error)."""
    v = str(value or "").strip().rstrip("/")
    if not v:
        return ("", f"{label} is empty — type the address, e.g. "
                     "https://192.168.11.29:9443" if required else "")
    p = urllib.parse.urlparse(v)
    if p.scheme not in ("http", "https") or not p.hostname:
        return "", f"{label} must start http:// or https:// with a host/IP."
    if p.username or p.password:
        return "", (f"{label} must not contain a username/password — "
                    "put the agent token in the token field instead.")
    return v, ""


def config_payload():
    """Configuration for the browser — token value NEVER included."""
    cfg = cfg_load()
    return {"ok": True, "apps": apps_payload(cfg), "server": cfg.get("server", ""),
            "nas_url": cfg.get("nas_url", ""),
            "token_set": bool(cfg.get("token")),
            "interval_minutes": cfg.get("interval_minutes", 5),
            "verify_tls": bool(cfg.get("verify_tls", True)),
            "config_path": os.environ.get("KIRRA_AGENT_CONFIG") or agent.default_config(),
            "guide": [
                "1. KirraWatch server: the address this agent reports to "
                "(server portal → Integrations shows the agent URL).",
                "2. Agent token: KirraWatch server portal → Integrations "
                "→ Generate agent token (shown once), paste it here. "
                "Leave blank to keep the saved token.",
                "3. KirraNAS (optional): your NAS portal address, e.g. "
                "https://192.168.11.32:8768 — used for the Open NAS "
                "link and reported with the heartbeat.",
                "4. Test connection first, then Save. Send heartbeat "
                "now proves the whole path."]}


def _tls_ctx(verify):
    return ssl.create_default_context() if verify else \
        ssl._create_unverified_context()


def _get(url, verify, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent":
                                               "KirraWatch-Agent-Portal"})
    with urllib.request.urlopen(req, timeout=timeout,
                                context=_tls_ctx(verify)) as r:
        return r.status, r.read(65536)


def test_watch(server, token="", verify=True):
    """Health check + token check. Token check posts command-done for
    command 0: the server validates the token first (401 = rejected)
    and completes nothing, so no fake event/device is created."""
    url, err = validate_url(server, "KirraWatch server address")
    if err:
        return {"ok": False, "plain": err}
    out = {"ok": False, "server": url}
    try:
        code, body = _get(url + "/health", verify)
        try:
            h = json.loads(body or b"{}")
        except Exception:
            h = {}
        out["health"] = {"http": code, "version": h.get("version", ""),
                         "status": h.get("status", "")}
    except urllib.error.HTTPError as e:
        return {**out, "plain": f"Server answered HTTP {e.code} on /health "
                                "— is that the KirraWatch server address?"}
    except Exception as e:
        hint = (" Certificate check failed — KirraWatch/NAS self-signed "
                "cert: install its CA, or untick Verify TLS on trusted "
                "LAN only." if "CERTIFICATE" in str(e).upper() else "")
        return {**out, "plain": f"Cannot reach {url}: {e}.{hint}"}
    plain = (f"KirraWatch reachable at {url}"
             + (f" (version {out['health']['version']})"
                if out["health"]["version"] else "") + ".")
    if not token:
        out["plain"] = plain + (" No token typed and none saved — "
                                "paste the agent token to test it too.")
        out["ok"] = True
        out["token_checked"] = False
        return out
    try:
        req = urllib.request.Request(
            url + "/api/agent/command-done",
            data=json.dumps({"command_id": 0,
                             "device": "connection-test"}).encode(),
            headers={"Content-Type": "application/json",
                     "X-KirraWatch-Token": token})
        with urllib.request.urlopen(req, timeout=8,
                                    context=_tls_ctx(verify)) as r:
            r.read()
        out.update(ok=True, token_checked=True, token_ok=True,
                   plain=plain + " Token accepted by the server. "
                                 "Save, then Send heartbeat now.")
    except urllib.error.HTTPError as e:
        if e.code == 401:
            out.update(token_checked=True, token_ok=False,
                       plain=plain + " Token REJECTED (401) — generate a "
                       "fresh agent token in KirraWatch → Integrations "
                       "and paste it exactly, no spaces.")
        else:
            out.update(token_checked=True, token_ok=False,
                       plain=plain + f" Token check answered HTTP {e.code}.")
    except Exception as e:
        out.update(token_checked=True, token_ok=False,
                   plain=plain + f" Token check failed: {e}")
    return out


def test_nas(nas_url, verify=True):
    url, err = validate_url(nas_url, "KirraNAS address")
    if err:
        return {"ok": False, "plain": err}
    for path in ("/health", "/"):
        try:
            code, body = _get(url + path, verify)
            version = ""
            try:
                version = json.loads(body or b"{}").get("version", "")
            except Exception:
                pass
            return {"ok": True, "nas_url": url,
                    "plain": f"KirraNAS reachable at {url} (HTTP {code}"
                             + (f", version {version}" if version else "")
                             + "). Save to keep it."}
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 302, 404) and path == "/health":
                continue
            return {"ok": e.code < 500, "nas_url": url,
                    "plain": f"KirraNAS answered HTTP {e.code} at {url}"
                             + (" — reachable (login page expected)."
                                if e.code < 500 else " — check the NAS.")}
        except Exception as e:
            hint = (" Certificate check failed — NAS self-signed cert: "
                    "install its CA, or untick Verify TLS on trusted "
                    "LAN only." if "CERTIFICATE" in str(e).upper() else "")
            return {"ok": False, "nas_url": url,
                    "plain": f"Cannot reach KirraNAS {url}: {e}.{hint}"}
    return {"ok": False, "nas_url": url,
            "plain": f"KirraNAS did not answer at {url}."}


# --- One Kirra Agent, roles for every Kirra app (Rasel 31 Dec 2026) ---
# Each app keeps its OWN url + token (each app mints its own token);
# one tray, one local portal, one heartbeat identity + capabilities.
APPS = [
    ("watch", "KirraWatch", "👁", "Monitoring, patch + Post-Install push, RMM", "https://192.168.11.29:9443"),
    ("nas", "KirraNAS", "🗄", "NAS status, sync pairing, app SSO identity", "https://192.168.11.32:8768"),
    ("deploy", "KirraDeploy", "🚀", "Inventory, post-deploy tasks, image target", "http://192.168.11.32:8773"),
    ("rescue", "KirraRescue", "🛟", "Disk/SMART info, live-image source status", "http://192.168.11.32:8772"),
    ("secure", "KirraSecure", "🛡", "Firewall/ad-block policy + endpoint health", "http://192.168.11.32:8780"),
    ("backup", "KirraBackup & Sync", "💾", "Backup/sync jobs, VSS freeze, restore status", "http://192.168.11.32:8766"),
    ("cloud", "KirraCloud", "☁", "Container/VM guest status, freeze, patch", ""),
]
APP_IDS = [a[0] for a in APPS]

def apps_payload(cfg=None):
    cfg = cfg if cfg is not None else cfg_load()
    saved = cfg.get("apps") or {}
    out = []
    for aid, name, icon, role, example in APPS:
        a = saved.get(aid) or {}
        url = a.get("url", "")
        if aid == "watch" and not url:
            url = cfg.get("server", "")
        if aid == "nas" and not url:
            url = cfg.get("nas_url", "")
        token_set = bool(a.get("token")) or (aid == "watch" and bool(cfg.get("token")))
        out.append({"id": aid, "name": name, "icon": icon, "role": role,
                    "example": example, "url": url, "token_set": token_set,
                    "enabled": bool(a.get("enabled", bool(url)))})
    return out

def test_app(aid, url, verify=True):
    meta = {a[0]: a for a in APPS}.get(aid)
    if not meta:
        return {"ok": False, "plain": "Unknown Kirra app."}
    url, err = validate_url(url, meta[1] + " address")
    if err:
        return {"ok": False, "plain": err}
    for path in ("/health", "/"):
        try:
            code, body = _get(url + path, verify)
            ver = ""
            try:
                ver = json.loads(body or b"{}").get("version", "")
            except Exception:
                pass
            return {"ok": True, "app": aid, "url": url,
                    "plain": f"{meta[1]} reachable at {url} (HTTP {code}"
                             + (f", version {ver}" if ver else "") + ")."}
        except urllib.error.HTTPError as e:
            if e.code < 500:
                return {"ok": True, "app": aid, "url": url,
                        "plain": f"{meta[1]} answered HTTP {e.code} at {url} — reachable (login expected)."}
        except Exception as e:
            if path == "/":
                return {"ok": False, "app": aid, "url": url,
                        "plain": f"Cannot reach {meta[1]} {url}: {e}"}
    return {"ok": False, "app": aid, "plain": f"{meta[1]} did not answer at {url}."}

def save_app(body):
    aid = str(body.get("app") or "")
    if aid not in APP_IDS:
        return {"ok": False, "plain": "Unknown Kirra app."}
    meta = {a[0]: a for a in APPS}[aid]
    url, err = validate_url(body.get("url"), meta[1] + " address", required=False)
    if err:
        return {"ok": False, "plain": err}
    cfg = cfg_load()
    apps = cfg.get("apps") or {}
    entry = dict(apps.get(aid) or {})
    entry["url"] = url
    entry["enabled"] = bool(body.get("enabled", bool(url)))
    token = str(body.get("token") or "").strip()
    if token:
        entry["token"] = token
    elif body.get("clear_token"):
        entry.pop("token", None)
    apps[aid] = entry
    cfg["apps"] = apps
    # Keep legacy Watch/NAS fields in sync (heartbeat path unchanged).
    if aid == "watch" and url:
        cfg["server"] = url
        if entry.get("token"):
            cfg["token"] = entry["token"]
    if aid == "nas":
        cfg["nas_url"] = url
    path = os.environ.get("KIRRA_AGENT_CONFIG") or agent.default_config()
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, path)
    except Exception as e:
        return {"ok": False, "plain": f"Could not save config: {e}"}
    plain = (f"{meta[1]} role saved" + (f": {url}" if url else " (no address — role off)")
             + ("; token saved (hidden)." if entry.get("token") else "; no token for this app."))
    journal("configuration", plain)
    return {"ok": True, "plain": plain, "apps": apps_payload(cfg)}


def save_config(body):
    """Save Watch/NAS/token/interval. Blank token keeps the saved one;
    clear_token removes it. Atomic write, 0600 where supported."""
    cfg = cfg_load()
    server, err = validate_url(body.get("server"), "KirraWatch server")
    if err:
        return {"ok": False, "plain": err}
    nas, err = validate_url(body.get("nas_url"), "KirraNAS", required=False)
    if err:
        return {"ok": False, "plain": err}
    try:
        interval = int(body["interval_minutes"]) \
            if body.get("interval_minutes") not in (None, "") else 5
    except Exception:
        return {"ok": False, "plain": "Check-in minutes must be a number."}
    if not 1 <= interval <= 1440:
        return {"ok": False,
                "plain": "Check-in minutes must be between 1 and 1440."}
    cfg["server"] = server
    cfg["nas_url"] = nas
    cfg["interval_minutes"] = interval
    cfg["verify_tls"] = bool(body.get("verify_tls", True))
    token = str(body.get("token") or "").strip()
    if token:
        cfg["token"] = token
    elif body.get("clear_token"):
        cfg.pop("token", None)
    path = os.environ.get("KIRRA_AGENT_CONFIG") or agent.default_config()
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, path)
    except Exception as e:
        return {"ok": False, "plain": f"Could not save config: {e}"}
    plain = (f"Saved. Agent reports to {server} every {interval} min"
             + (f"; KirraNAS {nas}" if nas else "; no KirraNAS set")
             + ("; token saved (hidden)." if cfg.get("token")
                else "; NO token saved — heartbeat will be rejected."))
    journal("configuration", plain)
    return {"ok": True, "plain": plain, **config_payload()}


def status_payload():
    cfg = cfg_load()
    inv = agent.inventory()
    pending, patch_msg = agent.patch_status()
    return {"ok": True, "version": VERSION, "port": PORT,
            "hostname": inv["hostname"], "ip": inv["ip"],
            "os": inv["os"] + " " + inv["os_release"], "user": inv["user"],
            "disk_total_gb": inv["disk_total_gb"],
            "disk_free_gb": inv["disk_free_gb"],
            "disk_used_pct": round(100 * (1 - inv["disk_free_gb"] /
                                          max(1, inv["disk_total_gb"]))),
            "patch_pending": pending, "patch_msg": patch_msg,
            "av_firewall": agent.av_firewall(),
            "server": cfg.get("server", ""),
            "nas_url": cfg.get("nas_url", ""),
            "token_set": bool(cfg.get("token")),
            "interval_minutes": cfg.get("interval_minutes", 5),
            "paused": agent.logs_paused(),
            "host": HOST, "local_only": HOST in ("127.0.0.1", "localhost"),
            "portal": f"http://127.0.0.1:{PORT}/"}


_PI_CACHE = {"at": 0, "cat": None}


def postinstall_catalogue(refresh=False):
    if not _pi:
        return {"ok": False, "error": "postinstall module missing beside agent"}
    if not refresh and _PI_CACHE["cat"] and time.time() - _PI_CACHE["at"] < 300:
        return _PI_CACHE["cat"]
    cat = _pi.catalogue()
    cat["guide"] = ["Post-Install on THIS PC: install allowed apps, patch, "
                    "uninstall (protected refused), debloat, customise, "
                    "Essential Eight, KirraSecure, Intune.",
                    "Restore point first. Preview, tick confirm, Apply — "
                    "Windows asks admin (UAC) once. Progress + log below.",
                    "Same policy the KirraWatch server can push to this agent."]
    try:
        apps = agent.collect_installed_apps(cfg_load())
    except Exception as e:
        apps = []
        cat["apps_error"] = str(e)
    cat["installed_apps"] = [
        {"name": a["name"], "id": a.get("winget_id") or a["name"],
         "publisher": a.get("publisher", ""), "version": a.get("version", ""),
         "protected": _pi.is_protected(a["name"], a.get("winget_id", "")),
         "category": _pi.categorise(a["name"])} for a in apps]
    cat["installed_count"] = len(cat["installed_apps"])
    cat["apps_plain"] = (f"{len(apps)} installed app(s) detected on this PC."
                         if apps else
                         "No installed apps detected yet — press Rescan apps. "
                         "On Windows this reads the registry + winget list.")
    _PI_CACHE.update(at=time.time(), cat=cat)
    return cat


def run_job(job_id, policy):
    job = JOBS[job_id]
    try:
        if platform.system() != "Windows":
            job.update(status="failed", progress=100,
                       plain="Post-Install apply is Windows-only on this PC; "
                             "preview/script still available. Patch/status/logs work here.")
            journal("postinstall", job["plain"], "failed")
            return
        script = _pi.script(policy)
        path = os.path.join(agent.DATA_DIR, "post-install.ps1")
        os.makedirs(agent.DATA_DIR, exist_ok=True)
        open(path, "w", encoding="utf-8-sig").write(script)  # PS5.1 needs BOM for emoji/UTF-8
        job.update(status="running", progress=30,
                   plain="Restore point + applying… admin (UAC) prompt on this PC.")
        ps = ("Start-Process powershell -Verb RunAs -Wait -ArgumentList "
              f"'-NoProfile -ExecutionPolicy Bypass -File \"{path}\"'")
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
        ok = r.returncode == 0
        job.update(status="completed" if ok else "failed", progress=100,
                   plain=("Post-Install finished. " if ok else "Post-Install failed. ")
                   + (r.stdout or r.stderr or "")[-400:])
        journal("postinstall", job["plain"], job["status"])
    except Exception as e:
        job.update(status="failed", progress=100, plain=f"Post-Install failed: {e}")
        journal("postinstall", job["plain"], "failed")


FAVICON_SVG = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'>"
               "<circle cx='50' cy='50' r='42' fill='#241a45'/>"
               "<circle cx='50' cy='50' r='26' fill='none' stroke='#f2c14e' stroke-width='10'/>"
               "<circle cx='50' cy='50' r='8' fill='#3ddc84'/></svg>")

PAGE = r"""<!doctype html><html><head><meta charset=utf-8>
<title>KirraWatch Agent — local portal</title>
<link rel=icon href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><circle cx='50' cy='50' r='42' fill='%23241a45'/><circle cx='50' cy='50' r='26' fill='none' stroke='%23f2c14e' stroke-width='10'/><circle cx='50' cy='50' r='8' fill='%233ddc84'/></svg>">
<meta name=viewport content="width=device-width,initial-scale=1"><style>
*{box-sizing:border-box}body{font-family:system-ui,sans-serif;margin:0;background:var(--bg,#17102b);color:var(--tx,#f4f1ff)}
header{position:sticky;top:0;z-index:5;display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding:12px 18px;background:linear-gradient(90deg,#241a45,#3b2566);border-bottom:2px solid #f2c14e}
h1{margin:0;color:#f2c14e;font-size:24px}.sub{color:#cbbfff;font-size:13px}
nav{display:flex;gap:8px;flex-wrap:wrap;padding:12px 18px 0}nav button,.btn{background:#2d1f57;color:#fff;border:1px solid #57439a;border-radius:10px;padding:9px 14px;cursor:pointer}
nav button.on{background:#f2c14e;color:#241a45;font-weight:700}
main{display:grid;grid-template-columns:220px minmax(0,1fr);gap:14px;padding:14px 18px 70px;width:100%;max-width:none;margin:0;align-items:start}#content{min-width:0}.cards>.card,.grid>.card{margin:0;height:100%}
.submenu{position:sticky;top:120px;align-self:start;display:flex;flex-direction:column;gap:6px;background:#241a45;border:1px solid #3a2d66;border-radius:14px;padding:10px;max-height:calc(100vh - 140px);overflow:auto}
.submenu button{text-align:left;background:transparent;color:inherit;border:1px solid transparent;border-radius:10px;padding:10px;cursor:pointer}
.submenu button:hover{border-color:#57439a}.tab{display:none}.tab.on{display:block}
.card{background:#241a45;border:1px solid #3a2d66;border-radius:14px;padding:15px;margin-bottom:12px;overflow-wrap:anywhere}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,170px),1fr));gap:12px}
.card b.big{font-size:30px;color:#f2c14e}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:12px}
.muted{color:#b9aede}.pill{border-radius:999px;padding:2px 10px;font-weight:700;font-size:12px}
.good{background:#14532d;color:#8ee6a8}.caution{background:#713f12;color:#fde68a}.bad{background:#7f1d1d;color:#fca5a5}.info{background:#1e3a8a;color:#bfdbfe}
.bar{height:12px;background:#17102b;border-radius:6px;overflow:hidden}.bar i{display:block;height:100%;background:#7b5cff}
.dock{position:fixed;right:16px;bottom:52px;display:flex;flex-direction:column;gap:8px;z-index:6}
.taskbar{position:fixed;left:0;right:0;bottom:0;background:#241a45;border-top:2px solid #f2c14e;padding:8px 16px;display:flex;gap:14px;align-items:center;z-index:6}
.skel{height:90px;border-radius:14px;background:linear-gradient(90deg,#241a45,#3b2566,#241a45);background-size:200% 100%;animation:sk 1.2s infinite}
@keyframes sk{to{background-position:-200% 0}}input,select{background:#17102b;color:#fff;border:1px solid #57439a;border-radius:8px;padding:8px}
body[data-view=list] .grid,body[data-view=list] .cards{grid-template-columns:minmax(0,1fr)}.card{overflow-wrap:anywhere;word-break:break-word}
/* ALIGNMENT STANDARD (Rasel 31 Dec 2026): header, top menu, submenu and content share one 16px left gutter; full width, never centred, cards stretch evenly */
html,body{width:100%;max-width:none;margin:0}body{overflow-x:hidden}
header,nav{padding-left:16px;padding-right:16px}
main{display:grid;grid-template-columns:220px minmax(0,1fr);gap:14px;padding:14px 16px 70px;width:100%;max-width:none;margin:0;align-items:start;justify-content:stretch}
.submenu{width:100%;min-width:0;justify-self:stretch}#content{min-width:0;width:100%;justify-self:stretch}.card:first-child{margin-top:0}
.cards,.grid{align-items:stretch;justify-content:stretch}.cards>.card,.grid>.card{margin:0;height:auto}

@media(max-width:820px){main{grid-template-columns:1fr}.submenu{position:static;flex-direction:row;overflow-x:auto}.submenu button{white-space:nowrap}}
</style></head><body>
<header><h1>👁 KirraWatch Agent</h1><span class=sub>Local portal · this PC only · no login · v__VERSION__</span>
<span style="margin-left:auto"></span><label>Theme <select id=theme onchange="setTheme(this.value)">
<option value=purple>Kirra Purple</option><option value=dark>Dark</option><option value=light>Light</option>
<option value=midnight>Midnight</option><option value=teal>Teal</option></select></label><label>▦ View <select onchange="setKirraView(this.value)"><option value=cards>▦ Cards</option><option value=list>☰ List</option></select></label></header>
<nav id=nav></nav>
<main><aside class=submenu id=submenu></aside><div id=content>
<section class="tab on" id=t-dashboard><div id=dash><div class=skel></div></div></section>
<section class=tab id=t-postinstall><div class=card><h3>⭐ Post-Install — this PC</h3><div id=piGuide class=muted>Loading…</div>
<p><label><input type=checkbox id=piRestore checked> Restore point first</label>
<label><input type=checkbox id=piDebloat checked> Debloat</label>
<label><input type=checkbox id=piCustom checked> Customise</label>
<label><input type=checkbox id=piSecure checked> KirraSecure</label>
<label><input type=checkbox id=piPatch> Patch all apps</label>
<label>Essential Eight <select id=piE8><option value=0>Off</option><option value=1>ML1</option><option value=2 selected>ML2</option><option value=3>ML3</option></select></label>
<label>Intune <select id=piIntune><option value=skip>Skip</option><option value=hash>Hash CSV</option><option value=enrol>Enrol guide</option></select></label></p>
<div class=grid><div class=card id=piInstallCard><h4>Install allowed apps</h4><div id=piInstall><div class=skel></div><p class=muted>Loading allowed apps…</p></div></div>
<div class=card id=piUninstallCard><h4>🗑 Remove detected apps</h4><p><input id=piSearch placeholder="Search apps…"> <button class=btn onclick="loadPI(true)">↻ Rescan apps</button> <span id=piUnCount class=muted></span></p><div id=piUninstall><div class=skel></div><p class=muted>Detecting installed apps on this PC…</p></div></div>
<div class=card id=piPatchCard style="display:none"><h4>🩹 Patch applications</h4><p class=muted>Tick apps to patch, or Patch ALL. Preview, tick confirm, Apply — restore point first, popup + log on this PC.</p><p><label><input type=checkbox id=piPatchAll> Patch ALL apps (winget upgrade --all)</label></p><p><input id=piPatchSearch placeholder="Search installed apps…"> <button class=btn onclick="piPatchSelect(true)">Select all shown</button> <button class=btn onclick="piPatchSelect(false)">Select none</button> <button class=btn onclick="loadPI(true)">↻ Rescan apps</button> <span id=piPatchCount class=muted></span></p><div id=piPatchList><div class=skel></div><p class=muted>Detecting installed apps on this PC…</p></div></div></div>
<p><button class=btn onclick=piPreview()>Preview plan</button> <span id=piMsg class=muted></span></p><div id=piPlan></div>
<p><label><input type=checkbox id=piConfirm> I previewed this exact plan</label>
<button class=btn onclick=piApply()>Apply on this PC</button></p><div id=piJob></div></div></section>
<section class=tab id=t-patch><div class=card><h3>🩹 Patch</h3><div id=patchBox class=muted>Loading…</div>
<p><button class=btn onclick="piPatchNow()">Patch applications now (Post-Install patch)</button></p></div></section>
<section class=tab id=t-status><div class=card><h3>Status</h3><div id=statusBox class=muted>Loading…</div>
<p><button class=btn onclick=sendNow()>Send heartbeat now</button>
<button class=btn onclick=pauseToggle()>Pause / Resume logs</button> <span id=statusMsg class=muted></span></p></div></section>
<section class=tab id=t-logs><div class=card><h3>Log Viewer</h3><div id=logChart></div><div id=logList class=muted>Loading…</div></div></section>
<section class=tab id=t-help><div class=card><h3>Help</h3>
<p><b>Beginner guide:</b> Dashboard shows this PC at a glance. ⚙ Configuration connects this agent: KirraWatch server address + agent token (test, then save), optional KirraNAS address, check-in minutes. Post-Install installs/patches/uninstalls/debloats with a restore point first — Preview before Apply; Patch Applications and Remove Apps apply only that section. Status sends a heartbeat to your KirraWatch server. Logs shows everything this agent did, plain English.</p>
<p>Server portal can also push Post-Install to this agent; result reports back to Agent Actions there.</p>
<h4 id=help-about>About</h4><p>KirraWatch Agent local portal v__VERSION__ · Concept/founder/project management: Rasel Mahmud · Developers: Ashi + Arizrah · MIT · KirraSyncAU@gmail.com · <a href="https://github.com/KirraSyncAU/KirraWatch" style="color:#f2c14e">github.com/KirraSyncAU/KirraWatch</a></p>
<p><span class="pill good">Good</span> <span class="pill caution">Caution</span> <span class="pill bad">Bad</span> <span class="pill info">Info</span> status colours stay the same in every theme.</p></div></section>
<section class=tab id=t-settings><div class=card id=cfgGuideCard><h3>⚙ Configuration — connect this agent</h3>
<div id=cfgGuide class=muted>Loading…</div></div>
<div class=grid>
<div class=card id=cfgWatchCard><h4>👁 KirraWatch server connection</h4>
<p><label>KirraWatch server address<br><input id=cfgServer size=42 placeholder="https://192.168.11.29:9443"></label></p>
<p><label>Agent token <span id=cfgTokenState class=pill></span><br>
<input id=cfgToken type=password size=42 autocomplete=off placeholder="Paste token — blank keeps saved token">
<button class=btn type=button onclick="cfgToken.type=cfgToken.type=='password'?'text':'password'">👁 Show/Hide</button></label></p>
<p class=muted>Token: KirraWatch server portal → Integrations → Generate agent token (shown once). Saved token is never shown here. Generate NEW there if lost — old token stops working.</p>
<p><label>Check-in every <input id=cfgInterval type=number min=1 max=1440 size=5> minutes</label>
<label><input type=checkbox id=cfgVerify> Verify TLS certificate</label></p>
<p class=muted>Untick Verify TLS only on your trusted LAN with a self-signed KirraWatch/NAS certificate. http:// is LAN-only; use https:// off-LAN.</p>
<p><button class=btn onclick=cfgTestWatch()>Test Watch connection + token</button>
<a class=btn id=cfgOpenWatch target=_blank rel=noopener>Open KirraWatch server portal</a></p>
<div id=cfgWatchResult></div></div>
<div class=card id=cfgNasCard><h4>🗄 KirraNAS connection (optional)</h4>
<p><label>KirraNAS portal address<br><input id=cfgNas size=42 placeholder="https://192.168.11.32:8768"></label></p>
<p class=muted>Your NAS portal (usually port 8768). Saved here for the Open NAS link and reported with the heartbeat so KirraWatch knows which NAS this PC belongs to. Backup/sync itself is KirraBackup &amp; Sync.</p>
<p><button class=btn onclick=cfgTestNas()>Test NAS connection</button>
<a class=btn id=cfgOpenNas target=_blank rel=noopener>Open KirraNAS portal</a></p>
<div id=cfgNasResult></div></div></div>
<div class=card id=cfgAppsCard><h4>🧩 One Kirra Agent — roles for every Kirra app</h4><p class=muted>One agent on this PC serves all Kirra apps. Each app has its own address + its own token (generate it in that app: Integrations / token panel). Test, then Save each role. Watch patch/Post-Install works today; other roles report status/heartbeat and accept that app's scoped commands as each server enables them.</p><div id=cfgApps class=grid>Loading…</div></div>
<div class=card id=cfgSaveCard><h4>Save + prove it</h4>
<p><button class=btn onclick=cfgSave()>💾 Save configuration</button>
<button class=btn onclick=sendNow2()>Send heartbeat now</button>
<label><input type=checkbox id=cfgClearToken> Remove saved token</label>
<span id=cfgMsg class=muted></span></p>
<div id=settingsBox class=muted></div>
<p class=muted>Config file: <span id=cfgPath></span> (token inside, keep private). Essential Eight: strong unique password 12+, 2FA, recovery codes, updates on, separate admin, restrict admin, app control, macros, hardening, backups.</p></div></section>
</div></main>
<div class=dock><button class=btn onclick="show('postinstall')">⭐ Post-Install</button>
<button class=btn onclick="show('dashboard')">Menu</button>
<button class=btn onclick="window.scrollTo({top:0,behavior:'smooth'})">↑ Top</button></div>
<div class=taskbar><b>KirraWatch Agent</b><span id=taskStatus class=muted>Ready</span>
<span style="flex:1"></span><span class=bar style="width:220px"><i id=taskBar style="width:0%"></i></span></div>
<script>
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const TABS=[['dashboard','Dashboard'],['postinstall','⭐ Post-Install'],['patchapps','🩹 Patch Applications'],['removeapps','🗑 Remove Apps'],['patch','Patch'],['status','Status'],['logs','Log Viewer'],['help','Help'],['settings','⚙ Configuration']];
const SUBS={settings:[['⭐ Configuration guide','cfgGuideCard'],['👁 KirraWatch connection','cfgWatchCard'],['🗄 KirraNAS connection','cfgNasCard'],['🧩 All Kirra app roles','cfgAppsCard'],['💾 Save + heartbeat','cfgSaveCard']],
postinstall:[['⭐ Post-Install','t-postinstall'],['🩹 Patch Applications','__patchapps'],['🗑 Remove Apps','__removeapps']],
dashboard:[['⭐ Dashboard','t-dashboard'],['⚙ Configuration',''],['⭐ Post-Install','']]};
nav.innerHTML=TABS.map(t=>'<button data-t='+t[0]+' onclick="show(\''+t[0]+'\')">'+t[1]+'</button>').join('');
function show(id){const navId=id;
 if(id=='patchapps'||id=='removeapps'){window._piScope=id=='patchapps'?'patch':'remove';id='postinstall'}
 else if(id=='postinstall'&&!window._piKeepScope){window._piScope=''}
 document.querySelectorAll('.tab').forEach(x=>x.classList.toggle('on',x.id=='t-'+id));
 document.querySelectorAll('#nav button').forEach(b=>b.classList.toggle('on',b.dataset.t==navId));
 const subs=SUBS[id];
 submenu.innerHTML='<b>'+esc((TABS.find(t=>t[0]==id)||[])[1]||id)+'</b>'+(subs?subs.map((s,i)=>'<button onclick="subGo(\''+s[1]+'\')">'+(i==0?'⭐ ':'')+esc(s[0].replace('⭐ ',''))+'</button>').join(''):TABS.map(t=>'<button onclick="show(\''+t[0]+'\')">'+(t[0]==id?'⭐ ':'')+t[1]+'</button>').join(''));
 if(id=='postinstall'){loadPI().then(()=>piScopeApply())} if(id=='logs')loadLogs(); if(id=='settings')loadConfig(); if(id=='dashboard'||id=='status'||id=='patch')loadStatus();}
function subGo(el){if(!el){return}if(el.startsWith('__')){show(el.slice(2));return}const x=document.getElementById(el);if(x)x.scrollIntoView({behavior:'smooth'})}
function setTheme(v){localStorage.setItem('kirra-theme',v);
 const th={purple:['#17102b','#f4f1ff'],dark:['#111','#eee'],light:['#f6f3ff','#241a45'],midnight:['#050510','#e8e8ff'],teal:['#062a2a','#e6fff8']}[v]||['#17102b','#f4f1ff'];
 document.body.style.setProperty('--bg',th[0]);document.body.style.setProperty('--tx',th[1]);}
theme.value=localStorage.getItem('kirra-theme')||'purple';setTheme(theme.value);
async function getj(u,ms){const c=new AbortController();const t=setTimeout(()=>c.abort(),ms||12000);
 try{const r=await fetch(u,{signal:c.signal});return await r.json()}finally{clearTimeout(t)}}
async function postj(u,b){const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});return r.json()}
let _st=null;
async function loadStatus(){try{_st=await getj('/api/status');
 dash.innerHTML='<div class=cards>'
 +'<div class=card><b class=big>'+esc(_st.hostname)+'</b><br><span class=muted>'+esc(_st.ip)+' · '+esc(_st.os)+'</span></div>'
 +'<div class=card>Disk free<b class=big> '+esc(_st.disk_free_gb)+' GB</b><div class=bar><i style="width:'+esc(_st.disk_used_pct)+'%"></i></div><span class=muted>'+esc(_st.disk_used_pct)+'% used</span></div>'
 +'<div class=card>Patch<br><b class=big>'+esc(_st.patch_pending??'—')+'</b><br><span class=muted>'+esc(_st.patch_msg)+'</span></div>'
 +'<div class=card>KirraWatch server<br><span class="pill '+(_st.token_set?'good':'caution')+'">'+(_st.token_set?'Token set':'No token — configure')+'</span><br><span class=muted>'+esc(_st.server)+' · every '+esc(_st.interval_minutes)+' min'+(_st.paused?' · PAUSED':'')+'</span><br><span class=muted>KirraNAS: '+esc(_st.nas_url||'not set')+'</span><br><button class=btn onclick="show(\'settings\')">⚙ Configuration</button></div></div>'
 +'<div class=card><h4>Antivirus / firewall</h4><p>'+esc(_st.av_firewall)+'</p></div>';
 patchBox.innerHTML='<p>'+esc(_st.patch_msg)+'</p><p class=muted>Patch applications via Post-Install (winget on Windows), schedule + report from server portal.</p>';
 statusBox.innerHTML='<p>'+esc(_st.hostname)+' ('+esc(_st.ip)+') · '+esc(_st.os)+' · user '+esc(_st.user)+'</p><p class=muted>Portal '+esc(_st.portal)+' · local-only, no login.</p>';
 taskStatus.textContent=_st.paused?'Paused':'Ready — '+_st.hostname;
 }catch(e){dash.innerHTML='<div class=card>Could not load status. <button class=btn onclick=loadStatus()>Retry</button></div>'}}
async function sendNow(){statusMsg.textContent='Sending…';const d=await postj('/api/heartbeat',{});statusMsg.textContent=d.plain||d.error||'Sent';loadStatus()}
async function pauseToggle(){const d=await postj('/api/pause',{});statusMsg.textContent=d.plain||'';loadStatus()}
let _pi=null;
function piForm(){const inst=[],un=[];
 document.querySelectorAll('.pi-inst:checked').forEach(c=>inst.push({id:c.value,name:c.dataset.name}));
 document.querySelectorAll('.pi-un:checked').forEach(c=>un.push({id:c.value,name:c.dataset.name,protected:false}));
 const pick=[];document.querySelectorAll('.pi-patchpick:checked').forEach(c=>pick.push({id:c.value,name:c.dataset.name}));
 return {restore_point:piRestore.checked,debloat:piDebloat.checked?undefined:{enabled:false},
  customize:piCustom.checked?undefined:{optimize:[],appearance:[],drivers:[]},
  kirrasecure:piSecure.checked?undefined:{enabled:false},
  essential8:{level:parseInt(piE8.value)},intune:piIntune.value,install:inst,uninstall:un,patch_apps:(window._piScope=='patch'?document.getElementById('piPatchAll').checked:piPatch.checked),patch_pick:pick,scope:window._piScope||undefined};}
function piApps(){const seen=new Set();return ((_pi||{}).installed_apps||[]).filter(a=>{const k=a.name.toLowerCase().replace(/[^a-z0-9]/g,'');if(seen.has(k))return false;seen.add(k);return true})}
function piRenderUn(){const q=(piSearch.value||'').toLowerCase();const all=piApps();
 const apps=all.filter(a=>!q||a.name.toLowerCase().includes(q));
 piUnCount.textContent='showing '+Math.min(apps.length,200)+' of '+all.length+' detected';
 piUninstall.innerHTML=apps.length?apps.slice(0,200).map(a=>'<label style="display:block;overflow-wrap:anywhere"><input type=checkbox class=pi-un value="'+esc(a.id)+'" data-name="'+esc(a.name)+'" '+(a.protected?'disabled':'')+'> '+esc(a.name)+' <small class=muted>'+esc(a.version||'')+' · '+esc(a.category)+(a.protected?' · protected — refused':'')+'</small></label>').join('')
 :'<p class=muted>'+esc((_pi||{}).apps_plain||'No detected apps.')+'</p><p><button class=btn onclick="loadPI(true)">↻ Rescan apps</button></p>';}
function piRenderPatch(){const q=(piPatchSearch.value||'').toLowerCase();const all=piApps();
 const apps=all.filter(a=>!q||a.name.toLowerCase().includes(q));
 piPatchList.innerHTML=apps.length?apps.slice(0,300).map(a=>'<label style="display:block;overflow-wrap:anywhere"><input type=checkbox class=pi-patchpick value="'+esc(a.id)+'" data-name="'+esc(a.name)+'" onchange="piPatchCountFn()"> '+esc(a.name)+' <small class=muted>'+esc(a.id)+' · '+esc(a.version||'')+' · '+esc(a.category)+'</small></label>').join('')
 :'<p class=muted>'+esc((_pi||{}).apps_plain||'No detected apps.')+'</p><p><button class=btn onclick="loadPI(true)">↻ Rescan apps</button></p>';
 piPatchCountFn();}
function piPatchCountFn(){const n=document.querySelectorAll('.pi-patchpick:checked').length;
 piPatchCount.textContent=n+' selected · '+piApps().length+' detected';}
function piPatchSelect(v){document.querySelectorAll('.pi-patchpick').forEach(c=>c.checked=v);piPatchCountFn();}
async function loadPI(refresh){if(_pi&&!refresh)return;
 piGuide.innerHTML='<div class=skel></div><p class=muted>Detecting installed apps on this PC (registry + winget)…</p>';
 piInstall.innerHTML='<div class=skel></div>';piUninstall.innerHTML='<div class=skel></div>';piPatchList.innerHTML='<div class=skel></div>';
 try{_pi=await getj('/api/postinstall'+(refresh?'?refresh=1':''),60000);
  if(!_pi||_pi.ok===false)throw new Error((_pi&&_pi.error)||'empty response');
  piGuide.innerHTML='<ol>'+(_pi.guide||[]).map(g=>'<li>'+esc(g)+'</li>').join('')+'</ol><p class=muted>'+esc(_pi.apps_plain||'')+(_pi.apps_error?' Error: '+esc(_pi.apps_error):'')+'</p>';
  piInstall.innerHTML=(_pi.allowed_apps||[]).map(a=>'<label style="display:block;overflow-wrap:anywhere"><input type=checkbox class=pi-inst value="'+esc(a.id)+'" data-name="'+esc(a.name)+'" '+(a.default?'checked':'')+'> '+esc(a.name)+' <small class=muted>'+esc(a.category)+'</small></label>').join('')||'<p class=muted>No allowed apps in catalogue.</p>';
  piSearch.oninput=piRenderUn;piPatchSearch.oninput=piRenderPatch;piRenderUn();piRenderPatch();
 }catch(e){_pi=null;const msg='Could not load installed apps ('+esc(e.name=='AbortError'?'timed out after 60s':e.message)+'). The agent portal is still running — Retry, or Rescan.';
  piGuide.innerHTML='<p>'+msg+'</p><p><button class=btn onclick="loadPI(true)">↻ Retry / Rescan apps</button></p>';
  piInstall.innerHTML='<p class=muted>'+msg+'</p>';piUninstall.innerHTML='<p class=muted>'+msg+'</p>';piPatchList.innerHTML='<p class=muted>'+msg+'</p>';}}
async function piPreview(){const d=await postj('/api/postinstall/preview',{form:piForm()});
 piPlan.innerHTML='<div class=card><h4>Preview — nothing applied yet</h4><ol>'+(d.steps||[]).map(x=>'<li>'+esc(x)+'</li>').join('')+'</ol></div>';
 piMsg.textContent='Preview ready — tick confirm, Apply.';}
async function piApply(){if(!piConfirm.checked){piMsg.textContent='Preview first, then tick confirm.';return}
 const d=await postj('/api/postinstall/apply',{form:piForm(),confirm:true});
 piMsg.textContent=d.plain||d.error||'';if(d.job_id)piPoll(d.job_id);}
async function piPoll(id){const d=await getj('/api/job?id='+id);
 piJob.innerHTML='<div class=card><span class="pill '+(d.status=='completed'?'good':d.status=='failed'?'bad':'info')+'">'+esc(d.status)+'</span> '+esc(d.plain||'')+'<div class=bar><i style="width:'+esc(d.progress||0)+'%"></i></div></div>';
 taskBar.style.width=(d.progress||0)+'%';taskStatus.textContent=d.plain||d.status;
 if(d.status=='running'||d.status=='pending')setTimeout(()=>piPoll(id),2000);}
function piScopeApply(){const sc=window._piScope||'';const ic=document.getElementById('piInstallCard'),uc=document.getElementById('piUninstallCard'),pc=document.getElementById('piPatchCard');
 if(ic)ic.style.display=(sc=='patch'||sc=='remove')?'none':'';
 if(uc)uc.style.display=sc=='patch'?'none':'';
 if(pc)pc.style.display=sc=='patch'?'':'none';
 piMsg.textContent=sc=='patch'?'Patch only — tick apps or Patch ALL, Preview, Apply.':sc=='remove'?'Remove only — tick apps, Preview, Apply.':'';
 if(sc=='patch')piRenderPatch();if(sc=='remove')piRenderUn();}
function setKirraView(v){v=(v=='list')?'list':'cards';document.body.dataset.view=v;try{localStorage.setItem('kirra-view',v)}catch(e){}}
try{setKirraView(localStorage.getItem('kirra-view')||'cards')}catch(e){}
function piPatchNow(){show('patchapps')}
let _cfg=null;
function cfgResult(el,d){el.innerHTML='<div class=card><span class="pill '+(d.ok?'good':'bad')+'">'+(d.ok?'Good':'Bad')+'</span> '+esc(d.plain||d.error||'')+'</div>'}
function cfgForm(){return {server:cfgServer.value.trim(),nas_url:cfgNas.value.trim(),token:cfgToken.value.trim(),interval_minutes:parseInt(cfgInterval.value)||5,verify_tls:cfgVerify.checked,clear_token:cfgClearToken.checked}}
async function loadConfig(){try{_cfg=await getj('/api/config');
 cfgGuide.innerHTML='<ol>'+(_cfg.guide||[]).map(g=>'<li>'+esc(g)+'</li>').join('')+'</ol>';
 cfgServer.value=_cfg.server||'';cfgNas.value=_cfg.nas_url||'';cfgToken.value='';
 cfgInterval.value=_cfg.interval_minutes||5;cfgVerify.checked=!!_cfg.verify_tls;cfgClearToken.checked=false;
 cfgTokenState.className='pill '+(_cfg.token_set?'good':'caution');
 cfgTokenState.textContent=_cfg.token_set?'Token saved (hidden)':'No token saved';
 cfgOpenWatch.href=_cfg.server||'#';cfgOpenNas.href=_cfg.nas_url||'#';
 cfgPath.textContent=_cfg.config_path||'';renderApps(_cfg.apps);
 settingsBox.innerHTML='<p>Saved: Watch '+esc(_cfg.server)+' · NAS '+esc(_cfg.nas_url||'not set')+' · token '+(_cfg.token_set?'set (hidden)':'NOT set')+' · every '+esc(_cfg.interval_minutes)+' min</p>';
 }catch(e){cfgGuide.innerHTML='Could not load configuration. <button class=btn onclick=loadConfig()>Retry</button>'}}
async function cfgTestWatch(){cfgWatchResult.innerHTML='<div class=skel></div>';
 const f=cfgForm();const d=await postj('/api/config/test-watch',f);cfgResult(cfgWatchResult,d);
 cfgOpenWatch.href=f.server||'#';}
async function cfgTestNas(){cfgNasResult.innerHTML='<div class=skel></div>';
 const f=cfgForm();const d=await postj('/api/config/test-nas',f);cfgResult(cfgNasResult,d);
 cfgOpenNas.href=f.nas_url||'#';}
function renderApps(apps){cfgApps.innerHTML=(apps||[]).map(a=>'<div class=card><h4>'+a.icon+' '+esc(a.name)+' <span class="pill '+(a.url?'good':'caution')+'">'+(a.url?'Connected address set':'Not set')+'</span> <span class="pill '+(a.token_set?'good':'caution')+'">'+(a.token_set?'Token set':'No token')+'</span></h4><p class=muted>'+esc(a.role)+'</p><p><label>Address<br><input id=appUrl_'+a.id+' size=38 value="'+esc(a.url)+'" placeholder="'+esc(a.example)+'"></label></p><p><label>Token (blank keeps saved)<br><input id=appTok_'+a.id+' type=password size=38 autocomplete=off></label> <label><input type=checkbox id=appEn_'+a.id+(a.enabled?' checked':'')+'> Enabled</label></p><p><button class=btn onclick="appTest(\''+a.id+'\')">Test</button> <button class=btn onclick="appSave(\''+a.id+'\')">Save role</button> '+(a.url?'<a class=btn target=_blank rel=noopener href="'+esc(a.url)+'">Open '+esc(a.name)+'</a>':'')+'</p><div id=appMsg_'+a.id+' class=muted></div></div>').join('')}
async function appTest(id){const m=document.getElementById('appMsg_'+id);m.textContent='Testing…';const d=await postj('/api/apps/test',{app:id,url:document.getElementById('appUrl_'+id).value,verify_tls:cfgVerify.checked});m.textContent=d.plain||d.error||''}
async function appSave(id){const m=document.getElementById('appMsg_'+id);m.textContent='Saving…';const d=await postj('/api/apps/save',{app:id,url:document.getElementById('appUrl_'+id).value,token:document.getElementById('appTok_'+id).value,enabled:document.getElementById('appEn_'+id).checked});m.textContent=d.plain||d.error||'';if(d.apps)renderApps(d.apps)}
async function cfgSave(){cfgMsg.textContent='Saving…';const d=await postj('/api/config/save',cfgForm());
 cfgMsg.textContent=d.plain||d.error||'';if(d.ok){cfgToken.value='';loadConfig();loadStatus();}}
async function sendNow2(){cfgMsg.textContent='Sending heartbeat…';
 const d=await postj('/api/heartbeat',{});cfgMsg.textContent=d.plain||d.error||'Sent';}
async function loadLogs(){const d=await getj('/api/logs');const rows=d.logs||[];
 const counts={};rows.forEach(r=>counts[r.status]=(counts[r.status]||0)+1);
 logChart.innerHTML='<div class=cards>'+Object.keys(counts).map(k=>'<div class=card><span class="pill '+(k=='completed'?'good':k=='failed'?'bad':'info')+'">'+esc(k)+'</span><b class=big> '+counts[k]+'</b></div>').join('')+'</div>';
 logList.innerHTML=rows.length?rows.map(r=>'<p><span class="pill '+(r.status=='completed'?'good':r.status=='failed'?'bad':'info')+'">'+esc(r.status)+'</span> <b>'+esc(r.action)+'</b> '+esc(r.plain)+(r.technical?'<br><small class=muted>'+esc(r.technical)+'</small>':'')+'<br><small class=muted>'+esc(r.ts)+'</small></p>').join(''):'No journal entries yet.';}
show('dashboard');
</script></body></html>""".replace("__VERSION__", VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else (
            body.encode() if isinstance(body, str) else json.dumps(body).encode())
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = self.path.split("?")[0]
        if u in ("/", "/index.html"):
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if u in ("/favicon.ico", "/favicon.svg"):
            return self._send(200, FAVICON_SVG, "image/svg+xml")
        if u == "/health":
            return self._send(200, {"ok": True, "version": VERSION,
                                    "port": PORT, "host": HOST,
                                    "local_only": HOST in ("127.0.0.1",
                                                           "localhost")})
        if u == "/api/status":
            return self._send(200, status_payload())
        if u == "/api/config":
            return self._send(200, config_payload())
        if u == "/api/postinstall":
            return self._send(200, postinstall_catalogue(
                refresh="refresh=1" in self.path))
        if u == "/api/logs":
            return self._send(200, {"ok": True, "logs": journal_list()})
        if u == "/api/job":
            from urllib.parse import parse_qs, urlparse
            jid = parse_qs(urlparse(self.path).query).get("id", [""])[0]
            return self._send(200, JOBS.get(jid, {"status": "unknown",
                                                  "plain": "job not found",
                                                  "progress": 0}))
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        # Same-origin browser posts only (local, or explicit LAN test host).
        _origin = self.headers.get("Origin", "")
        _host = self.headers.get("Host", "")
        if _origin and "127.0.0.1" not in _origin \
                and "localhost" not in _origin \
                and _host not in _origin:
            return self._send(403, {"error": "cross-site POST blocked"})
        try:
            body = json.loads(self.rfile.read(
                int(self.headers.get("Content-Length") or 0)) or b"{}")
        except Exception:
            body = {}
        u = self.path.split("?")[0]
        if u == "/api/config/test-watch":
            cfg = cfg_load()
            token = str(body.get("token") or "").strip() or cfg.get("token", "")
            r = test_watch(body.get("server") or cfg.get("server", ""),
                           token, bool(body.get("verify_tls", True)))
            journal("configuration", "Watch test: " + r["plain"],
                    "completed" if r["ok"] else "failed")
            return self._send(200, r)
        if u == "/api/config/test-nas":
            r = test_nas(body.get("nas_url") or cfg_load().get("nas_url", ""),
                         bool(body.get("verify_tls", True)))
            journal("configuration", "NAS test: " + r["plain"],
                    "completed" if r["ok"] else "failed")
            return self._send(200, r)
        if u == "/api/apps/test":
            r = test_app(str(body.get("app") or ""), body.get("url") or "",
                         bool(body.get("verify_tls", True)))
            journal("configuration", "App test: " + r["plain"],
                    "completed" if r["ok"] else "failed")
            return self._send(200, r)
        if u == "/api/apps/save":
            r = save_app(body)
            return self._send(200 if r["ok"] else 400, r)
        if u == "/api/config/save":
            r = save_config(body)
            return self._send(200 if r["ok"] else 400, r)
        if u == "/api/postinstall/preview":
            if not _pi:
                return self._send(500, {"error": "postinstall module missing"})
            policy = _pi.build_policy({**(body.get("form") or {}),
                                       "source": "kirrawatch-agent-portal"})
            return self._send(200, {"ok": True, "steps": policy.get("steps", []),
                                    "summary": policy.get("summary", ""),
                                    "refused_protected":
                                        policy.get("refused_protected", [])})
        if u == "/api/postinstall/apply":
            if not body.get("confirm"):
                return self._send(400, {"error": "Preview first, then tick confirm."})
            if not _pi:
                return self._send(500, {"error": "postinstall module missing"})
            policy = _pi.build_policy({**(body.get("form") or {}),
                                       "source": "kirrawatch-agent-portal"})
            jid = str(int(time.time() * 1000))
            JOBS[jid] = {"status": "pending", "progress": 5,
                         "plain": "Post-Install queued: " + policy.get("summary", "")}
            journal("postinstall", JOBS[jid]["plain"], "pending")
            threading.Thread(target=run_job, args=(jid, policy),
                             daemon=True).start()
            return self._send(200, {"ok": True, "job_id": jid,
                                    "plain": JOBS[jid]["plain"]})
        if u == "/api/heartbeat":
            cfg = cfg_load()
            try:
                resp = agent.send(cfg, agent.collect(cfg))
                done = agent.handle_commands(cfg, resp)
                journal("heartbeat", "Heartbeat sent to KirraWatch server.")
                return self._send(200, {"ok": True, "plain": "Heartbeat sent.",
                                        "commands": done})
            except Exception as e:
                journal("heartbeat", f"Heartbeat failed: {e}", "failed")
                return self._send(502, {"ok": False, "error": str(e),
                                        "plain": f"Heartbeat failed: {e}"})
        if u == "/api/pause":
            path = os.path.join(agent.DATA_DIR, "kirrawatch-agent-paused.json")
            try:
                if os.path.exists(path):
                    os.remove(path)
                    plain = "Logs resumed."
                else:
                    os.makedirs(agent.DATA_DIR, exist_ok=True)
                    open(path, "w", encoding="utf-8").write("{}")
                    plain = "Logs paused — Resume to send again."
            except Exception as e:
                return self._send(500, {"ok": False, "error": str(e)})
            journal("pause", plain)
            return self._send(200, {"ok": True, "plain": plain})
        return self._send(404, {"error": "not found"})


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Kirra Agent local portal")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--host", default=HOST,
                    help="default 127.0.0.1 local-only; 0.0.0.0 = LAN test")
    ap.add_argument("--open", action="store_true", help="open browser")
    a, _unknown = ap.parse_known_args(argv)
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    url = f"http://127.0.0.1:{a.port}/"
    print(f"KirraWatch Agent portal {VERSION} {url} host={a.host} "
          f"({'local-only' if a.host in ('127.0.0.1', 'localhost') else 'LAN test'}, no login)")
    journal("portal", f"Agent portal started {url}")
    if a.open:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    srv.serve_forever()


if __name__ == "__main__":
    main()
