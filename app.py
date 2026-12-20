#!/usr/bin/env python3
"""KirraWatch — lightweight open-source SIEM dashboard for firewall logs.

Python standard library only. Ingests syslog (UDP+TCP) from UniFi UDM,
Sophos XG/XGS and generic sources, stores events in SQLite, and serves a
dashboard with stats, search and simple alert rules.

LAN-only by design: no login in v1. Do not port-forward the dashboard.
"""
import argparse, json, os, random, re, socket, sqlite3, sys, threading, time
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = {
    "web_port": 8767,
    "syslog_port": 5514,
    "syslog_udp": True,
    "syslog_tcp": True,
    "db_path": "kirrawatch.db",
    "retention_days": 30,
    "webhook_url": "",
    "alerts": {
        "block_rate_per_min": 100,      # blocked events in one minute
        "scan_distinct_ports": 15,      # distinct dst ports from one src IP / hour
        "auth_failures": 10,            # auth failures from one src IP / hour
    },
}

# ---------------------------------------------------------------- parsers
KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

def _kv(line):
    return {k.lower(): v.strip('"') for k, v in KV_RE.findall(line)}

def _action_from(text):
    t = text.lower()
    if re.search(r"\b(drop|dropped|deny|denied|block|blocked|reject|rejected)\b", t):
        return "blocked"
    if re.search(r"\b(accept|accepted|allow|allowed|pass|passed|forward|forwarded)\b", t):
        return "allowed"
    return "info"

def parse_sophos(line):
    """Sophos XG/XGS: key=value pairs, e.g. device="SFW" log_type="Firewall"
    log_component="Dropped" src_ip=... dst_ip=... dst_port=... protocol=TCP"""
    f = _kv(line)
    if not (f.get("device") or f.get("log_type") or f.get("src_ip")):
        return None
    comp = (f.get("log_component") or "").lower()
    ltype = (f.get("log_type") or "").lower()
    if "drop" in comp or "denied" in comp:
        action = "blocked"
    elif "allowed" in comp or ltype == "firewall":
        action = "allowed"
    else:
        action = _action_from(comp + " " + ltype)
    threat = ""
    if ltype in ("idp", "ips", "atp", "antivirus", "anti-virus", "web filter", "application filter"):
        threat = f.get("message") or f.get("log_component") or ltype
        if action == "info":
            action = "blocked"
    if "authentication" in ltype or "auth" in comp:
        threat = threat or "auth"
    return {
        "vendor": "sophos", "action": action,
        "src_ip": f.get("src_ip", ""), "dst_ip": f.get("dst_ip", ""),
        "src_port": _int(f.get("src_port")), "dst_port": _int(f.get("dst_port")),
        "protocol": f.get("protocol", ""), "country": f.get("src_country", "") or f.get("dst_country", ""),
        "threat": threat, "message": f.get("message") or line[:300], "raw": line,
    }

def parse_udm(line):
    """UniFi UDM / iptables-style: [LAN_LOCAL-...-D] DESCR="..." IN=... SRC=.. DST=.. PROTO=TCP SPT=.. DPT=..
    Also CEF-ish lines containing CEF: with src=/dst=/dpt=/act="""
    f = _kv(line)
    src = f.get("src", ""); dst = f.get("dst", "")
    if not (src and dst):
        return None
    tag = ""
    m = re.search(r'\[([A-Z0-9_\-]+)\]', line)
    if m:
        tag = m.group(1)
    descr = f.get("descr", "")
    blob = (tag + " " + descr + " " + f.get("act", "")).lower()
    if tag.endswith("-d") or "drop" in blob or "block" in blob or "deny" in blob:
        action = "blocked"
    elif tag.endswith("-a") or "accept" in blob or "allow" in blob:
        action = "allowed"
    else:
        action = _action_from(blob)
    threat = ""
    if any(w in blob for w in ("threat", "ips", "ids", "malware", "scan")):
        threat = descr or tag
    return {
        "vendor": "udm", "action": action, "src_ip": src, "dst_ip": dst,
        "src_port": _int(f.get("spt") or f.get("sport")), "dst_port": _int(f.get("dpt")),
        "protocol": f.get("proto", ""), "country": f.get("srccountry", "") or f.get("country", ""),
        "threat": threat, "message": descr or tag or line[:300], "raw": line,
    }

def parse_generic(line):
    ips = IP_RE.findall(line)
    return {
        "vendor": "generic", "action": _action_from(line),
        "src_ip": ips[0] if ips else "", "dst_ip": ips[1] if len(ips) > 1 else "",
        "src_port": None, "dst_port": None, "protocol": "", "country": "",
        "threat": "auth" if re.search(r'auth.*fail|failed.*login|invalid user', line, re.I) else "",
        "message": line[:300], "raw": line,
    }

def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None

def parse_line(line):
    line = line.strip()
    if not line:
        return None
    # strip syslog priority/header noise
    line = re.sub(r'^<\d+>', '', line)
    for parser in (parse_sophos, parse_udm):
        try:
            ev = parser(line)
        except Exception:
            ev = None
        if ev:
            return ev
    return parse_generic(line)

# ---------------------------------------------------------------- storage
class Store:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        with self.lock:
            self.db.execute("""CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, ts TEXT NOT NULL, vendor TEXT, action TEXT,
                src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER,
                protocol TEXT, country TEXT, threat TEXT, message TEXT, raw TEXT)""")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_ts ON events(ts)")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_src ON events(src_ip)")
            self.db.commit()

    def add(self, ev, ts=None):
        ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self.lock:
            self.db.execute(
                "INSERT INTO events(ts,vendor,action,src_ip,dst_ip,src_port,dst_port,protocol,country,threat,message,raw)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts, ev["vendor"], ev["action"], ev["src_ip"], ev["dst_ip"], ev["src_port"],
                 ev["dst_port"], ev["protocol"], ev["country"], ev["threat"], ev["message"], ev["raw"]))
            self.db.commit()

    def query(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def prune(self, days):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self.lock:
            self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self.db.commit()

# ---------------------------------------------------------------- alerts
def compute_alerts(store, cfg):
    a = cfg.get("alerts", {})
    alerts = []
    hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    minute_ago = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(timespec="seconds")
    rows = store.query("SELECT COUNT(*) c FROM events WHERE action='blocked' AND ts>=?", (minute_ago,))
    if rows and rows[0]["c"] >= a.get("block_rate_per_min", 100):
        alerts.append({"rule": "block-rate-spike", "detail": f"{rows[0]['c']} blocked events in the last minute"})
    for r in store.query(
            "SELECT src_ip, COUNT(DISTINCT dst_port) p FROM events WHERE ts>=? AND src_ip!='' AND dst_port IS NOT NULL"
            " GROUP BY src_ip HAVING p>=?", (hour_ago, a.get("scan_distinct_ports", 15))):
        alerts.append({"rule": "possible-port-scan",
                       "detail": f"{r['src_ip']} touched {r['p']} distinct destination ports in the last hour"})
    for r in store.query(
            "SELECT src_ip, COUNT(*) c FROM events WHERE ts>=? AND threat='auth' AND src_ip!=''"
            " GROUP BY src_ip HAVING c>=?", (hour_ago, a.get("auth_failures", 10))):
        alerts.append({"rule": "repeated-auth-failures",
                       "detail": f"{r['src_ip']} had {r['c']} authentication failures in the last hour"})
    return alerts

def fire_webhook(url, alerts):
    if not url or not alerts:
        return
    try:
        req = urllib.request.Request(url, data=json.dumps({"source": "kirrawatch", "alerts": alerts}).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
    except Exception as e:
        print("webhook failed:", e, file=sys.stderr)

# ---------------------------------------------------------------- stats
def stats(store):
    day_ago = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    def one(sql, args=(day_ago,)):
        r = store.query(sql, args)
        return r[0]["c"] if r else 0
    timeline = store.query(
        "SELECT substr(ts,1,13) h, COUNT(*) c, SUM(action='blocked') b FROM events WHERE ts>=?"
        " GROUP BY h ORDER BY h", (day_ago,))
    return {
        "events_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=?"),
        "blocked_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND action='blocked'"),
        "allowed_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND action='allowed'"),
        "threats_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND threat!='' AND threat!='auth'"),
        "top_src": store.query("SELECT src_ip k, COUNT(*) c FROM events WHERE ts>=? AND src_ip!=''"
                               " GROUP BY src_ip ORDER BY c DESC LIMIT 10", (day_ago,)),
        "top_dst_ports": store.query("SELECT dst_port k, COUNT(*) c FROM events WHERE ts>=? AND dst_port IS NOT NULL"
                                     " GROUP BY dst_port ORDER BY c DESC LIMIT 10", (day_ago,)),
        "top_countries": store.query("SELECT country k, COUNT(*) c FROM events WHERE ts>=? AND country!=''"
                                     " GROUP BY country ORDER BY c DESC LIMIT 10", (day_ago,)),
        "vendors": store.query("SELECT vendor k, COUNT(*) c FROM events WHERE ts>=? GROUP BY vendor", (day_ago,)),
        "timeline": timeline,
    }

# ---------------------------------------------------------------- demo seed
def seed_demo(store):
    rng = random.Random(42)
    countries = ["AU", "US", "CN", "RU", "NL", "DE", "SG", "BR"]
    ports = [22, 23, 80, 443, 3389, 53, 8080, 8443, 25, 445]
    now = datetime.now(timezone.utc)
    for i in range(600):
        ts = (now - timedelta(minutes=rng.randint(0, 60 * 23))).isoformat(timespec="seconds")
        src = f"203.0.113.{rng.randint(2, 250)}" if rng.random() < 0.6 else f"192.168.10.{rng.randint(2, 80)}"
        dst = "192.168.10.10"
        port = rng.choice(ports)
        blocked = rng.random() < 0.55
        if rng.random() < 0.5:
            line = (f'kernel: [WAN_LOCAL-10000-D] DESCR="Block all" IN=eth0 OUT= SRC={src} DST={dst} '
                    f'PROTO=TCP SPT={rng.randint(1024,65000)} DPT={port}') if blocked else \
                   (f'kernel: [LAN_IN-10000-A] DESCR="Allow LAN" IN=br0 OUT=eth0 SRC={src} DST=198.51.100.20 '
                    f'PROTO=TCP SPT={rng.randint(1024,65000)} DPT={port}')
        else:
            comp = "Dropped" if blocked else "Allowed"
            line = (f'device="SFW" log_type="Firewall" log_component="{comp}" src_ip={src} dst_ip={dst} '
                    f'src_port={rng.randint(1024,65000)} dst_port={port} protocol=TCP '
                    f'src_country={rng.choice(countries)} message="Firewall rule"')
        ev = parse_line(line)
        if ev:
            store.add(ev, ts=ts)
    # a scanner + auth failures so alerts demo well
    for p in range(20, 45):
        ev = parse_line(f'kernel: [WAN_LOCAL-10000-D] DESCR="Block all" IN=eth0 SRC=203.0.113.99 DST=192.168.10.10 PROTO=TCP SPT=40000 DPT={p}')
        store.add(ev, ts=(now - timedelta(minutes=5)).isoformat(timespec="seconds"))
    for _ in range(14):
        ev = parse_line('device="SFW" log_type="Authentication" log_component="Authentication" src_ip=203.0.113.77 dst_ip=192.168.10.10 dst_port=443 protocol=TCP message="auth failure"')
        if ev:
            ev["threat"] = "auth"
            store.add(ev, ts=(now - timedelta(minutes=3)).isoformat(timespec="seconds"))

# ---------------------------------------------------------------- syslog
def syslog_udp(store, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    while True:
        data, _ = s.recvfrom(65535)
        for line in data.decode("utf-8", "replace").splitlines():
            ev = parse_line(line)
            if ev:
                store.add(ev)

def syslog_tcp(store, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(50)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=_tcp_client, args=(store, conn), daemon=True).start()

def _tcp_client(store, conn):
    buf = b""
    try:
        while True:
            chunk = conn.recv(65535)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                ev = parse_line(line.decode("utf-8", "replace"))
                if ev:
                    store.add(ev)
    except OSError:
        pass
    finally:
        conn.close()

# ---------------------------------------------------------------- web UI
PAGE = """<!doctype html><html><head><meta charset=utf-8><title>KirraWatch</title>
<link rel=icon href=/icon.webp><meta name=viewport content="width=device-width,initial-scale=1">
<style>
body{font-family:system-ui,sans-serif;background:#17102b;color:#eee;margin:0;padding:20px}
h1{color:#f2c14e;display:flex;gap:12px;align-items:center}h1 img{width:44px;height:44px;border-radius:10px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:#241a45;border-radius:12px;padding:14px}.card b{font-size:28px;color:#f2c14e}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin-top:12px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:5px;text-align:left;border-bottom:1px solid #3a2d66}
.bar{display:flex;align-items:flex-end;gap:2px;height:80px}.bar div{background:#7b5cff;flex:1;min-height:2px}
.bar div.blk{background:#e5484d}input,select{background:#241a45;color:#eee;border:1px solid #3a2d66;border-radius:8px;padding:7px}
.alert{background:#4a1f2b;border-left:4px solid #e5484d;padding:10px;border-radius:8px;margin:6px 0}
small{color:#b9aede}.blocked{color:#ff8a8e}.allowed{color:#8ee6a8}
</style></head><body>
<h1><img src=/icon.webp>KirraWatch</h1>
<p><small>Lightweight SIEM for UDM / Sophos / syslog &middot; LAN only, no login in v1 &middot; auto-refresh 30s</small></p>
<div id=alerts></div>
<div class=cards id=cards></div>
<div class=grid>
 <div class=card><h3>Events per hour (24h)</h3><div class=bar id=timeline></div></div>
 <div class=card><h3>Top source IPs</h3><table id=top_src></table></div>
 <div class=card><h3>Top destination ports</h3><table id=top_ports></table></div>
 <div class=card><h3>Top countries</h3><table id=top_countries></table></div>
</div>
<div class=card style="margin-top:12px"><h3>Recent events</h3>
<input id=q placeholder="search text / IP"> <select id=action><option value="">all actions</option>
<option>blocked</option><option>allowed</option><option>info</option></select>
<select id=vendor><option value="">all vendors</option><option>udm</option><option>sophos</option><option>generic</option></select>
<button onclick=loadEvents()>Search</button>
<table id=events></table></div>
<script>
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function load(){
 const s=await(await fetch('/api/stats')).json();
 cards.innerHTML=[['Events 24h',s.events_24h],['Blocked',s.blocked_24h],['Allowed',s.allowed_24h],['Threats',s.threats_24h]]
  .map(x=>`<div class=card>${x[0]}<br><b>${x[1]}</b></div>`).join('');
 const rows=(id,data)=>document.getElementById(id).innerHTML=data.map(r=>`<tr><td>${esc(r.k)}</td><td>${r.c}</td></tr>`).join('')||'<tr><td>no data</td></tr>';
 rows('top_src',s.top_src);rows('top_ports',s.top_dst_ports);rows('top_countries',s.top_countries);
 const max=Math.max(1,...s.timeline.map(t=>t.c));
 timeline.innerHTML=s.timeline.map(t=>`<div title="${t.h}:00 ${t.c} events, ${t.b||0} blocked" style="height:${Math.max(3,t.c/max*100)}%"></div>`).join('');
 alerts.innerHTML=(s.alerts||[]).map(a=>`<div class=alert><b>${esc(a.rule)}</b> — ${esc(a.detail)}</div>`).join('');
 loadEvents();
}
async function loadEvents(){
 const p=new URLSearchParams({q:q.value,action:action.value,vendor:vendor.value});
 const ev=await(await fetch('/api/events?'+p)).json();
 events.innerHTML='<tr><th>Time</th><th>Vendor</th><th>Action</th><th>Source</th><th>Dest</th><th>Port</th><th>Country</th><th>Message</th></tr>'+
  ev.map(e=>`<tr><td>${esc(e.ts)}</td><td>${esc(e.vendor)}</td><td class=${esc(e.action)}>${esc(e.action)}</td><td>${esc(e.src_ip)}</td><td>${esc(e.dst_ip)}</td><td>${esc(e.dst_port??'')}</td><td>${esc(e.country)}</td><td>${esc(e.message)}</td></tr>`).join('');
}
load();setInterval(load,30000);
</script></body></html>"""

def make_handler(store, cfg):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def _send(self, code, body, ctype="application/json"):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/":
                return self._send(200, PAGE, "text/html; charset=utf-8")
            if u.path == "/icon.webp":
                p = os.path.join(BASE, "assets", "icon.webp")
                if os.path.exists(p):
                    return self._send(200, open(p, "rb").read(), "image/webp")
                return self._send(404, {"error": "no icon"})
            if u.path == "/api/stats":
                s = stats(store)
                s["alerts"] = compute_alerts(store, cfg)
                return self._send(200, s)
            if u.path == "/api/events":
                q = parse_qs(u.query)
                where, args = ["1=1"], []
                if q.get("q", [""])[0]:
                    where.append("(raw LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR message LIKE ?)")
                    like = "%" + q["q"][0] + "%"; args += [like] * 4
                if q.get("action", [""])[0]:
                    where.append("action=?"); args.append(q["action"][0])
                if q.get("vendor", [""])[0]:
                    where.append("vendor=?"); args.append(q["vendor"][0])
                limit = min(int(q.get("limit", ["100"])[0] or 100), 1000)
                rows = store.query(
                    f"SELECT ts,vendor,action,src_ip,dst_ip,src_port,dst_port,protocol,country,threat,message"
                    f" FROM events WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?", args + [limit])
                return self._send(200, rows)
            return self._send(404, {"error": "not found"})
    return H

def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    if path and os.path.exists(path):
        with open(path) as f:
            user = json.load(f)
        cfg.update({k: v for k, v in user.items() if k != "alerts"})
        cfg["alerts"] = {**DEFAULT_CONFIG["alerts"], **user.get("alerts", {})}
    return cfg

def main():
    ap = argparse.ArgumentParser(description="KirraWatch SIEM dashboard")
    ap.add_argument("--config", default=os.path.join(BASE, "config.json"))
    ap.add_argument("--demo", action="store_true", help="seed sample UDM+Sophos events")
    ap.add_argument("--port", type=int)
    ap.add_argument("--syslog-port", type=int)
    args = ap.parse_args()
    cfg = load_config(args.config)
    if args.port:
        cfg["web_port"] = args.port
    if args.syslog_port:
        cfg["syslog_port"] = args.syslog_port
    db_path = cfg["db_path"]
    if not os.path.isabs(db_path):
        db_path = os.path.join(BASE, db_path)
    if args.demo and os.path.exists(db_path):
        os.remove(db_path)
    store = Store(db_path)
    if args.demo:
        seed_demo(store)
        print("demo events seeded")
    store.prune(cfg.get("retention_days", 30))
    if cfg.get("syslog_udp", True):
        threading.Thread(target=syslog_udp, args=(store, cfg["syslog_port"]), daemon=True).start()
    if cfg.get("syslog_tcp", True):
        threading.Thread(target=syslog_tcp, args=(store, cfg["syslog_port"]), daemon=True).start()
    def housekeeping():
        seen = set()
        while True:
            time.sleep(300)
            store.prune(cfg.get("retention_days", 30))
            alerts = compute_alerts(store, cfg)
            fresh = [a for a in alerts if a["detail"] not in seen]
            seen.update(a["detail"] for a in alerts)
            fire_webhook(cfg.get("webhook_url", ""), fresh)
    threading.Thread(target=housekeeping, daemon=True).start()
    print(f"KirraWatch dashboard http://0.0.0.0:{cfg['web_port']}/  syslog udp/tcp :{cfg['syslog_port']}")
    ThreadingHTTPServer(("0.0.0.0", cfg["web_port"]), make_handler(store, cfg)).serve_forever()

if __name__ == "__main__":
    main()
