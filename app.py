#!/usr/bin/env python3
"""KirraWatch — lightweight open-source SIEM dashboard for firewall logs.

Python standard library only. Ingests syslog (UDP+TCP) from UniFi UDM,
Sophos XG/XGS and generic sources, stores events in SQLite, and serves a
dashboard with stats, search and simple alert rules.

First-run setup wizard (/setup): create your own admin login, or
explicitly continue without login on a trusted LAN only. Do not
port-forward the dashboard. Behind KirraNAS its gatekeeper is in front.
"""
import argparse, hashlib, hmac, html, json, os, queue, random, re, secrets, shutil, socket, sqlite3, string, subprocess, sys, threading, time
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
    "wazuh": {
        "installed": False,          # set true by the one-click install
        "version": "4.9.2",          # pinned Wazuh version
        "manager_host": "",          # address agents/firewalls use to reach Wazuh
        "dashboard_port": 5601,
        "forward_enabled": False,    # forward parsed events to Wazuh as syslog/CEF
        "forward_host": "127.0.0.1",
        "forward_port": 514,         # Wazuh manager syslog input (UDP)
        "passwords": {},             # generated on install; CHANGE-ME: rotate and keep config.json private
    },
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
        if FORWARDER is not None:
            FORWARDER.enqueue(ev)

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


# ---------------------------------------------------------------- wazuh
FORWARDER = None  # set in main() when forwarding is configured

def _gen_password(n=20):
    alphabet = string.ascii_letters + string.digits + "!@#%*-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(n))

def wazuh_compose(cfg):
    w = cfg["wazuh"]; v = w.get("version", "4.9.2")
    pw = w.get("passwords", {})
    idx_pw = pw.get("indexer", "CHANGE-ME-indexer-password")
    api_pw = pw.get("api", "CHANGE-ME-api-password")
    dash_pw = pw.get("dashboard", "CHANGE-ME-dashboard-password")
    return f"""# KirraWatch-generated Wazuh single-node stack (manager + indexer + dashboard).
# WARNING: needs 4GB+ RAM (8GB recommended) and vm.max_map_count=262144 on the host.
# WARNING: passwords below were generated by KirraWatch and are also stored in
# config.json - CHANGE-ME: rotate them and keep both files private (chmod 600).
# First run: generate indexer certificates per Wazuh docker docs
# (config/wazuh_indexer_ssl_certs) or the indexer will not start.
services:
  wazuh.manager:
    image: wazuh/wazuh-manager:{v}
    container_name: kirrawatch-wazuh-manager
    restart: unless-stopped
    ports:
      - "1514:1514"        # agent events
      - "1515:1515"        # agent enrolment
      - "514:514/udp"      # syslog input (KirraWatch forwards here)
      - "55000:55000"      # Wazuh API
    environment:
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD={idx_pw}
      - FILEBEAT_SSL_VERIFICATION_MODE=none
      - SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/root-ca.pem
      - SSL_CERTIFICATE=/etc/ssl/filebeat.pem
      - SSL_KEY=/etc/ssl/filebeat.key
      - API_USERNAME=wazuh-wui
      - API_PASSWORD={api_pw}
    volumes:
      - ./ossec.conf.snippet.xml:/var/ossec/etc/ossec.conf.snippet.xml:ro
      - ./kirrawatch_rules.xml:/var/ossec/etc/rules/kirrawatch_rules.xml:ro
      - wazuh-manager-data:/var/ossec/data
    ulimits:
      memlock: {{soft: -1, hard: -1}}
      nofile: {{soft: 655360, hard: 655360}}
  wazuh.indexer:
    image: wazuh/wazuh-indexer:{v}
    container_name: kirrawatch-wazuh-indexer
    restart: unless-stopped
    ports:
      - "9200:9200"
    environment:
      - OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD={idx_pw}
    volumes:
      - wazuh-indexer-data:/var/lib/wazuh-indexer
    ulimits:
      memlock: {{soft: -1, hard: -1}}
      nofile: {{soft: 65536, hard: 65536}}
  wazuh.dashboard:
    image: wazuh/wazuh-dashboard:{v}
    container_name: kirrawatch-wazuh-dashboard
    restart: unless-stopped
    ports:
      - "{w.get('dashboard_port', 5601)}:5601"
    environment:
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD={idx_pw}
      - WAZUH_API_URL=https://wazuh.manager
      - API_USERNAME=wazuh-wui
      - API_PASSWORD={api_pw}
      - DASHBOARD_USERNAME=kibanaserver
      - DASHBOARD_PASSWORD={dash_pw}
    depends_on:
      - wazuh.indexer
      - wazuh.manager
volumes:
  wazuh-manager-data:
  wazuh-indexer-data:
"""

OSSEC_SNIPPET = """<!-- KirraWatch: merge into the Wazuh manager ossec.conf, then restart the manager.
     Enables syslog reception (UDP 514) for KirraWatch CEF forwarding and
     firewall syslog sent directly to Wazuh. Restrict allowed-ips to your LAN. -->
<ossec_config>
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>192.168.0.0/16</allowed-ips>
    <allowed-ips>10.0.0.0/8</allowed-ips>
    <allowed-ips>172.16.0.0/12</allowed-ips>
  </remote>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/kirrawatch-forwarded.log</location>
  </localfile>
</ossec_config>
"""

KIRRAWATCH_RULES = """<!-- KirraWatch CEF rules for Wazuh. CEF:0|KirraSyncAU|KirraWatch|... -->
<group name="kirrawatch,firewall,">
  <rule id="100100" level="3">
    <decoded_as>cef</decoded_as>
    <field name="cef.vendor">KirraSyncAU</field>
    <description>KirraWatch forwarded firewall event</description>
  </rule>
  <rule id="100101" level="7">
    <if_sid>100100</if_sid>
    <field name="cef.act">blocked</field>
    <description>KirraWatch: blocked traffic</description>
  </rule>
  <rule id="100102" level="10">
    <if_sid>100100</if_sid>
    <field name="cef.cs3">.+</field>
    <description>KirraWatch: threat event</description>
  </rule>
</group>
"""

def install_wazuh(cfg, base=BASE, run_docker=True):
    """One-click install: write compose + config snippets, generate passwords,
    enable forwarding, optionally docker compose up. Returns result dict."""
    w = cfg.setdefault("wazuh", dict(DEFAULT_CONFIG["wazuh"]))
    pw = w.setdefault("passwords", {})
    for key in ("indexer", "api", "dashboard"):
        if not pw.get(key):
            pw[key] = _gen_password()
    wdir = os.path.join(base, "wazuh")
    os.makedirs(wdir, exist_ok=True)
    files = {}
    for name, content in (("docker-compose.yml", wazuh_compose(cfg)),
                          ("ossec.conf.snippet.xml", OSSEC_SNIPPET),
                          ("kirrawatch_rules.xml", KIRRAWATCH_RULES)):
        path = os.path.join(wdir, name)
        with open(path, "w") as f:
            f.write(content)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        files[name] = path
    w["installed"] = True
    w["forward_enabled"] = True
    if not w.get("forward_host"):
        w["forward_host"] = "127.0.0.1"
    result = {"ok": True, "files": files, "docker": "not run",
              "warning": "CHANGE-ME: generated passwords are in config.json and wazuh/docker-compose.yml - rotate them and keep both private. Wazuh needs 4GB+ RAM."}
    if run_docker:
        if shutil.which("docker"):
            try:
                r = subprocess.run(["docker", "compose", "-f", files["docker-compose.yml"], "up", "-d"],
                                   capture_output=True, text=True, timeout=300)
                result["docker"] = "started" if r.returncode == 0 else "failed: " + (r.stderr or r.stdout)[-500:]
            except Exception as e:
                result["docker"] = f"failed: {e}"
        else:
            result["docker"] = "docker not found - run: docker compose -f wazuh/docker-compose.yml up -d"
    return result

def wazuh_health(cfg, timeout=2):
    w = cfg.get("wazuh", {})
    host = w.get("manager_host") or w.get("forward_host") or "127.0.0.1"
    url = f"http://{host}:{w.get('dashboard_port', 5601)}/"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return {"reachable": True, "url": url, "status": r.status}
    except urllib.error.HTTPError as e:  # 401/302 still means dashboard is up
        return {"reachable": True, "url": url, "status": e.code}
    except Exception as e:
        return {"reachable": False, "url": url, "error": str(e)}

def wazuh_status(cfg, demo=False, base=BASE):
    w = cfg.get("wazuh", {})
    host = w.get("manager_host") or "<manager-ip>"
    v = w.get("version", "4.9.2")
    status = {
        "installed": bool(w.get("installed")),
        "forward_enabled": bool(w.get("forward_enabled")),
        "forward_host": w.get("forward_host", "127.0.0.1"),
        "forward_port": w.get("forward_port", 514),
        "manager_host": w.get("manager_host", ""),
        "dashboard_port": w.get("dashboard_port", 5601),
        "dashboard_url": f"http://{host}:{w.get('dashboard_port', 5601)}/",
        "version": v,
        "resource_warning": "Wazuh needs 4GB+ RAM (8GB recommended) and vm.max_map_count=262144.",
        "password_warning": "CHANGE-ME: generated passwords live in config.json - rotate and keep private.",
        "agent_debian": (f"curl -so wazuh-agent.deb https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_{v}-1_amd64.deb"
                         f" && sudo WAZUH_MANAGER='{host}' dpkg -i ./wazuh-agent.deb && sudo systemctl enable --now wazuh-agent"),
        "agent_windows": (f"Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-{v}-1.msi -OutFile wazuh-agent.msi; "
                          f"msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER='{host}'"),
    }
    if demo:
        status.update({"state": "running (demo)", "installed": True, "forward_enabled": True,
                       "manager_host": "192.0.2.50", "dashboard_url": "http://192.0.2.50:5601/",
                       "health": {"reachable": True, "status": 200, "url": "http://192.0.2.50:5601/"}})
        return status
    compose = os.path.join(base, "wazuh", "docker-compose.yml")
    if not w.get("installed") and not os.path.exists(compose):
        status["state"] = "not installed"
    else:
        status["state"] = "configured"
        if shutil.which("docker"):
            try:
                r = subprocess.run(["docker", "ps", "--format", "{{.Names}}"],
                                   capture_output=True, text=True, timeout=10)
                if "kirrawatch-wazuh" in (r.stdout or ""):
                    status["state"] = "running"
            except Exception:
                pass
        if status["state"] != "running":
            h = wazuh_health(cfg)
            status["health"] = h
            if h["reachable"]:
                status["state"] = "running"
    return status

# ---------------------------------------------------------- CEF forwarding
def _cef_escape(v):
    return str(v or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")

def _ext_escape(v):
    return str(v or "").replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")

def format_cef(ev):
    sev = 8 if ev.get("threat") else (5 if ev.get("action") == "blocked" else 2)
    ext = [f"src={_ext_escape(ev.get('src_ip'))}", f"dst={_ext_escape(ev.get('dst_ip'))}",
           f"act={_ext_escape(ev.get('action'))}", f"cs1={_ext_escape(ev.get('vendor'))} cs1Label=vendor",
           f"cs2={_ext_escape(ev.get('country'))} cs2Label=country",
           f"cs3={_ext_escape(ev.get('threat'))} cs3Label=threat"]
    if ev.get("src_port"):
        ext.append(f"spt={ev['src_port']}")
    if ev.get("dst_port"):
        ext.append(f"dpt={ev['dst_port']}")
    if ev.get("protocol"):
        ext.append(f"proto={_ext_escape(ev['protocol'])}")
    return (f"CEF:0|KirraSyncAU|KirraWatch|1.0|{_cef_escape(ev.get('action'))}|"
            f"{_cef_escape(ev.get('message'))[:120]}|{sev}|" + " ".join(ext))

def format_syslog_cef(ev, hostname="kirrawatch"):
    ts = datetime.now().strftime("%b %d %H:%M:%S")
    return f"<134>{ts} {hostname} KirraWatch: {format_cef(ev)}"

class WazuhForwarder:
    """Background thread forwarding parsed events to Wazuh as syslog/CEF UDP."""
    def __init__(self, cfg):
        self.cfg = cfg
        self.q = queue.Queue(maxsize=10000)
        self.sent = 0; self.errors = 0
        threading.Thread(target=self._run, daemon=True).start()
    def enqueue(self, ev):
        if not self.cfg.get("wazuh", {}).get("forward_enabled"):
            return
        try:
            self.q.put_nowait(ev)
        except queue.Full:
            self.errors += 1
    def send_one(self, ev):
        w = self.cfg["wazuh"]
        msg = format_syslog_cef(ev).encode()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(msg, (w.get("forward_host", "127.0.0.1"), int(w.get("forward_port", 514))))
        self.sent += 1
        return msg.decode()
    def _run(self):
        while True:
            ev = self.q.get()
            try:
                self.send_one(ev)
            except Exception as e:
                self.errors += 1
                print("wazuh forward failed:", e, file=sys.stderr)

def save_config(cfg, path):
    if not path:
        return False
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return True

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
<p><small>Lightweight SIEM for UDM / Sophos / syslog &middot; LAN only · own login via /setup &middot; auto-refresh 30s</small></p>
<div id=alerts></div>
<div class=cards id=cards></div>
<div class=grid>
 <div class=card><h3>Events per hour (24h)</h3><div class=bar id=timeline></div></div>
 <div class=card><h3>Top source IPs</h3><table id=top_src></table></div>
 <div class=card><h3>Top destination ports</h3><table id=top_ports></table></div>
 <div class=card><h3>Top countries</h3><table id=top_countries></table></div>
</div>

<div class=card style="margin-top:12px"><h3>Wazuh SIEM (optional, advanced)</h3>
<p><small id=wazuh_warn></small></p>
<p>Status: <b id=wazuh_state>loading…</b> &middot; <span id=wazuh_health></span></p>
<p><label>Manager address (for agents) <input id=w_manager placeholder="192.0.2.50"></label>
<label><input type=checkbox id=w_forward> Forward events to Wazuh (syslog/CEF)</label>
<label>Forward to <input id=w_fhost size=14> : <input id=w_fport size=5></label></p>
<p><button onclick=wazuhInstall()>Install Wazuh (one click)</button>
<button onclick=wazuhSave()>Save settings</button>
<button onclick=wazuhTest()>Test send</button>
<a id=wazuh_link href=# target=_blank rel=noopener><button type=button>Open Wazuh dashboard</button></a></p>
<p><small id=wazuh_msg></small></p>
<details><summary>Agent install commands</summary>
<p>Debian/Ubuntu:<br><code id=w_agent_deb style="word-break:break-all"></code></p>
<p>Windows (PowerShell, admin):<br><code id=w_agent_win style="word-break:break-all"></code></p></details>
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

async function wazuhLoad(){
 const w=await(await fetch('/api/wazuh')).json();
 wazuh_state.textContent=w.state+(w.installed?' · installed':'');
 wazuh_warn.textContent=w.resource_warning+' '+w.password_warning;
 wazuh_health.textContent=w.health?('dashboard '+(w.health.reachable?'reachable':'not reachable')):'';
 w_manager.value=w.manager_host||'';w_forward.checked=!!w.forward_enabled;
 w_fhost.value=w.forward_host||'127.0.0.1';w_fport.value=w.forward_port||514;
 wazuh_link.href=w.dashboard_url;w_agent_deb.textContent=w.agent_debian;w_agent_win.textContent=w.agent_windows;
}
async function wazuhPost(path,body){
 const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-KirraWatch':'1'},body:JSON.stringify(body||{})});
 const d=await r.json();wazuh_msg.textContent=d.message||d.error||JSON.stringify(d);wazuhLoad();return d;
}
function wazuhInstall(){if(confirm('Install Wazuh single-node stack? Needs 4GB+ RAM. Writes wazuh/docker-compose.yml, generates passwords, enables event forwarding, and starts it if Docker is available.'))wazuhPost('/api/wazuh/install',{manager_host:w_manager.value});}
function wazuhSave(){wazuhPost('/api/wazuh/settings',{manager_host:w_manager.value,forward_enabled:w_forward.checked,forward_host:w_fhost.value,forward_port:parseInt(w_fport.value)||514});}
function wazuhTest(){wazuhPost('/api/wazuh/test',{});}
load();wazuhLoad();setInterval(load,30000);
</script></body></html>"""

# ---------------------------------------------------------- first-run setup
# Rasel 25 Dec 2026: setup wizard after installation / from the login
# screen for every Kirra app. KirraWatch had no login (trusted LAN);
# now: create your own admin (login then required), or explicitly
# continue without login. Existing no-login installs have no account
# to sign in with first, so run setup promptly via KirraNAS gate/LAN.
SESSIONS = {}
def _hash_pw(pw, salt=None):
    salt=salt or secrets.token_hex(16)
    return {"salt":salt,"hash":hashlib.pbkdf2_hmac(
        "sha256",pw.encode(),bytes.fromhex(salt),200_000).hex()}
def _check_pw(pw, rec):
    try: return hmac.compare_digest(_hash_pw(pw,rec["salt"])["hash"],rec["hash"])
    except Exception: return False
def setup_state(cfg):
    has_admin=bool((cfg.get("admin") or {}).get("hash"))
    return {"needs_setup": not has_admin and not cfg.get("setup_done"),
            "has_admin": has_admin}
def create_own_admin(cfg, cfg_path, username, password, confirm):
    username=(username or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,32}",username):
        return {"ok":False,"error":"Username: 2-32 letters, numbers, . _ or -"}
    if len(password or "")<8:
        return {"ok":False,"error":"Password must be at least 8 characters."}
    if password!=confirm:
        return {"ok":False,"error":"Passwords do not match — type the same password twice."}
    cfg["admin"]={"username":username, **_hash_pw(password)}
    cfg["setup_done"]=True
    if cfg_path: save_config(cfg, cfg_path)
    return {"ok":True,"username":username}
def auth_page(title, err="", setup=False):
    form=('<form method=POST action=/setup><input name=username placeholder=Username required>'
          '<input name=password type=password placeholder="Password (8+ characters)" required>'
          '<input name=confirm type=password placeholder="Repeat password" required>'
          '<button>Create admin &amp; open KirraWatch</button></form>'
          '<form method=POST action=/setup/skip><button style="background:#4a3a7a;color:#fff">'
          'Continue without login (trusted LAN only)</button></form>'
          '<p class=muted>Behind KirraNAS? Its login already guards this app; '
          'an own account adds a second lock for direct access.</p>'
          if setup else
          '<form method=POST action=/login><input name=username placeholder=Username required>'
          '<input name=password type=password placeholder=Password required>'
          '<button>Login</button></form>')
    return ('<!doctype html><html><head><meta charset=utf-8>'
      '<meta name=viewport content="width=device-width,initial-scale=1">'
      f'<title>{title}</title><style>body{{font-family:system-ui;background:#17102b;'
      'color:#fff;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}'
      '.card{background:#241a45;padding:28px;border-radius:16px;max-width:440px;width:100%}'
      'input,button{display:block;margin:10px 0;padding:11px;width:100%;border-radius:8px;box-sizing:border-box}'
      'button{background:#e8b64c;border:0;font-weight:700;cursor:pointer}'
      '.muted{color:#cbbcff;font-size:13px}.err{color:#ff9d9d}</style></head>'
      f'<body><div class=card><h1>👁️ KirraWatch</h1><p>{title}</p>'
      f'<p class=err>{html.escape(err)}</p>{form}</div></body></html>')

def make_handler(store, cfg, cfg_path=None, demo=False):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def _send(self, code, body, ctype="application/json", headers=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k,v in (headers or {}).items(): self.send_header(k,v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def _session(self):
            m=re.search(r"kirrawatch=([A-Za-z0-9_-]+)", self.headers.get("Cookie",""))
            return SESSIONS.get(m.group(1)) if m else None
        def _authed(self):
            return demo or not setup_state(cfg)["has_admin"] or bool(self._session())
        def _redirect(self, loc, cookie=None):
            h={"Location":loc}
            if cookie: h["Set-Cookie"]=cookie
            return self._send(302,"","text/html",headers=h)
        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/setup":
                if demo or not setup_state(cfg)["needs_setup"]:
                    return self._redirect("/" if self._authed() else "/login")
                return self._send(200, auth_page(
                    "Setup wizard — first time here? Create your own admin, "
                    "or continue without login.", setup=True),
                    "text/html; charset=utf-8")
            if u.path == "/login":
                if setup_state(cfg)["needs_setup"] and not demo:
                    return self._redirect("/setup")
                if self._authed(): return self._redirect("/")
                return self._send(200, auth_page(
                    "Sign in with your KirraWatch account."),
                    "text/html; charset=utf-8")
            if u.path == "/logout":
                return self._redirect("/login","kirrawatch=; Max-Age=0; Path=/")
            if not self._authed():
                if u.path.startswith("/api/"):
                    return self._send(401, {"error":"login required"})
                return self._redirect("/login")
            if u.path == "/" and setup_state(cfg)["needs_setup"] and not demo:
                return self._redirect("/setup")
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
            if u.path == "/api/wazuh":
                return self._send(200, wazuh_status(cfg, demo=demo))
            if u.path == "/api/wazuh/health":
                return self._send(200, wazuh_health(cfg))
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

        def _guard(self):
            if self.headers.get("X-KirraWatch") == "1":
                return True
            ref = self.headers.get("Referer", "")
            host = self.headers.get("Host", "")
            return bool(host) and urlparse(ref).netloc == host
        def do_POST(self):
            u = urlparse(self.path)
            if u.path in ("/setup","/setup/skip","/login"):
                length=int(self.headers.get("Content-Length") or 0)
                form={k:v[0] for k,v in parse_qs(
                    self.rfile.read(length).decode(errors="replace")).items()}
                if u.path=="/setup/skip":
                    if setup_state(cfg)["needs_setup"]:
                        cfg["setup_done"]=True
                        if cfg_path: save_config(cfg,cfg_path)
                    return self._redirect("/")
                if u.path=="/setup":
                    if demo or not setup_state(cfg)["needs_setup"]:
                        return self._send(409, auth_page(
                            "Setup is already done — please sign in."),
                            "text/html; charset=utf-8")
                    r=create_own_admin(cfg,cfg_path,form.get("username",""),
                                       form.get("password",""),form.get("confirm",""))
                    if not r["ok"]:
                        return self._send(400, auth_page("Setup wizard",r["error"],
                                          setup=True),"text/html; charset=utf-8")
                    token=secrets.token_urlsafe(24)
                    SESSIONS[token]={"username":r["username"]}
                    return self._redirect("/",
                        f"kirrawatch={token}; HttpOnly; Path=/; SameSite=Lax")
                rec=cfg.get("admin") or {}
                if form.get("username")==rec.get("username") and \
                        _check_pw(form.get("password",""),rec):
                    token=secrets.token_urlsafe(24)
                    SESSIONS[token]={"username":rec["username"]}
                    return self._redirect("/",
                        f"kirrawatch={token}; HttpOnly; Path=/; SameSite=Lax")
                return self._send(401, auth_page(
                    "Sign in with your KirraWatch account.",
                    "Login failed — check username/password."),
                    "text/html; charset=utf-8")
            if not self._authed():
                return self._send(401, {"error":"login required"})
            if not u.path.startswith("/api/wazuh/"):
                return self._send(404, {"error": "not found"})
            if not self._guard():
                return self._send(403, {"error": "cross-site POST blocked"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                body = {}
            w = cfg.setdefault("wazuh", dict(DEFAULT_CONFIG["wazuh"]))
            if u.path == "/api/wazuh/install":
                if body.get("manager_host"):
                    w["manager_host"] = str(body["manager_host"]).strip()
                try:
                    result = install_wazuh(cfg, run_docker=not demo)
                    saved = save_config(cfg, cfg_path) if cfg_path else False
                except Exception as e:
                    return self._send(500, {"error": f"install failed: {e}"})
                return self._send(200, {"ok": True, "docker": result["docker"], "saved": saved,
                    "message": f"Wazuh configured. Docker: {result['docker']}. {result['warning']}"})
            if u.path == "/api/wazuh/settings":
                if "manager_host" in body:
                    w["manager_host"] = str(body["manager_host"]).strip()
                if "forward_enabled" in body:
                    w["forward_enabled"] = bool(body["forward_enabled"])
                if body.get("forward_host"):
                    w["forward_host"] = str(body["forward_host"]).strip()
                if body.get("forward_port"):
                    w["forward_port"] = int(body["forward_port"])
                try:
                    saved = save_config(cfg, cfg_path) if cfg_path else False
                except Exception as e:
                    return self._send(500, {"error": f"could not save config (read-only?): {e}"})
                return self._send(200, {"ok": True, "saved": saved, "message": "Wazuh settings saved."})
            if u.path == "/api/wazuh/test":
                ev = {"vendor": "kirrawatch", "action": "info", "src_ip": "192.0.2.10",
                      "dst_ip": "192.0.2.50", "src_port": 12345, "dst_port": 443,
                      "protocol": "TCP", "country": "", "threat": "",
                      "message": "KirraWatch Wazuh forwarding test", "raw": ""}
                try:
                    if demo:
                        return self._send(200, {"ok": True, "message": "Demo: would send " + format_syslog_cef(ev)})
                    fwd = FORWARDER or WazuhForwarder(cfg)
                    msg = fwd.send_one(ev)
                    return self._send(200, {"ok": True, "message": f"Test event sent to {w.get('forward_host')}:{w.get('forward_port')} - {msg}"})
                except Exception as e:
                    return self._send(500, {"error": f"test send failed: {e}"})
            return self._send(404, {"error": "not found"})
    return H

def load_config(path):
    cfg = dict(DEFAULT_CONFIG)
    if path and os.path.exists(path):
        with open(path) as f:
            user = json.load(f)
        cfg.update({k: v for k, v in user.items() if k not in ("alerts", "wazuh")})
        cfg["alerts"] = {**DEFAULT_CONFIG["alerts"], **user.get("alerts", {})}
        cfg["wazuh"] = {**DEFAULT_CONFIG["wazuh"], **user.get("wazuh", {})}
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
    global FORWARDER
    if not args.demo:
        FORWARDER = WazuhForwarder(cfg)
        if cfg.get("wazuh", {}).get("forward_enabled"):
            print(f"Wazuh forwarding on -> {cfg['wazuh'].get('forward_host')}:{cfg['wazuh'].get('forward_port')} (syslog/CEF)")
    print(f"KirraWatch dashboard http://0.0.0.0:{cfg['web_port']}/  syslog udp/tcp :{cfg['syslog_port']}")
    ThreadingHTTPServer(("0.0.0.0", cfg["web_port"]),
                        make_handler(store, cfg, cfg_path=args.config, demo=args.demo)).serve_forever()

if __name__ == "__main__":
    main()
