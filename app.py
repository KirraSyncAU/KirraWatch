#!/usr/bin/env python3
"""KirraWatch — lightweight open-source SIEM dashboard for firewall logs.

Python standard library only. Ingests syslog (UDP+TCP) from UniFi UDM,
Sophos XG/XGS and generic sources, stores events in SQLite, and serves a
dashboard with stats, search and simple alert rules.

First-run setup wizard (/setup): create your own admin login, or
explicitly continue without login on a trusted LAN only. Do not
port-forward the dashboard. Behind KirraNAS its gatekeeper is in front.
"""
import argparse, csv, hashlib, hmac, html, io, ipaddress, json, os, queue, random, re, secrets, shutil, socket, sqlite3, string, subprocess, sys, threading, time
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
        "block_rate_per_min": 100, "scan_distinct_ports": 15, "auth_failures": 10,
        "beacon_events": 30, "new_country": True, "high_risk_ports": [23,445,3389,5900,6379,27017],
    },
    "auth": {"username": "admin", "password_hash": ""},  # pbkdf2 hash; empty = LAN no-login (demo/dev only)
    "threat_intel": {"ips": [], "cidrs": [], "source": "manual"},  # MISP/feed import lands here
    "integrations": {k: {"enabled": False, "url": ""} for k in
        ["graylog","elastic","security_onion","velociraptor","thehive","misp","suricata","zeek","splunk"]},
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
    if tag.lower().endswith("-d") or "drop" in blob or "block" in blob or "deny" in blob:
        action = "blocked"
    elif tag.lower().endswith("-a") or "accept" in blob or "allow" in blob:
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
    for parser in (parse_suricata, parse_zeek, parse_pfsense, parse_sophos, parse_udm):
        try:
            ev = parser(line)
        except Exception:
            ev = None
        if ev:
            return enrich(ev)
    return enrich(parse_generic(line))


# ---------------------------------------------------------------- enrichment
SERVICES={21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",443:"HTTPS",445:"SMB",993:"IMAPS",995:"POP3S",1194:"OpenVPN",1723:"PPTP",3306:"MySQL",3389:"RDP",5060:"SIP",5900:"VNC",6379:"Redis",8080:"HTTP-alt",8443:"HTTPS-alt",9200:"Elasticsearch",27017:"MongoDB",51820:"WireGuard"}
INTEL={"ips":set(),"cidrs":[]}
def set_intel(cfg):
    t=cfg.get("threat_intel",{}); INTEL["ips"]=set(t.get("ips",[]))
    INTEL["cidrs"]=[]
    for c in t.get("cidrs",[]):
        try: INTEL["cidrs"].append(ipaddress.ip_network(c,strict=False))
        except ValueError: pass
def intel_hit(ip):
    if not ip: return False
    if ip in INTEL["ips"]: return True
    try:
        a=ipaddress.ip_address(ip); return any(a in n for n in INTEL["cidrs"])
    except ValueError: return False
def scope(ip):
    try:
        a=ipaddress.ip_address(ip)
        return "private" if a.is_private else ("reserved" if a.is_reserved or a.is_loopback else "public")
    except ValueError: return ""
def enrich(ev):
    blob=(ev.get("threat","")+" "+ev.get("message","")+" "+ev.get("raw","")).lower()
    port=ev.get("dst_port"); ev["service"]=SERVICES.get(port,"")
    ev["src_scope"]=scope(ev.get("src_ip",""))
    cat,mitre,sev="network","",1
    if intel_hit(ev.get("src_ip")) or intel_hit(ev.get("dst_ip")):
        cat,mitre,sev="threat-intel","Command and Control · T1071",9; ev["threat"]=ev.get("threat") or "threat-intel hit"
    elif ev.get("threat")=="auth" or re.search(r"auth.*fail|failed.*login|invalid user|brute",blob):
        cat,mitre,sev="authentication","Credential Access · T1110 Brute Force",6
    elif re.search(r"scan|recon|port.?sweep",blob):
        cat,mitre,sev="recon","Reconnaissance · T1595 Active Scanning",5
    elif re.search(r"malware|virus|trojan|ransom|exploit|ips|ids|signature",blob):
        cat,mitre,sev="intrusion","Initial Access · T1190 Exploit Public-Facing App",8
    elif ev.get("action")=="blocked":
        cat,sev="firewall-block",3
        if port in (23,445,3389,5900,6379,27017): mitre,sev="Lateral Movement · T1021 Remote Services",6
    elif ev.get("action")=="allowed": cat,sev="firewall-allow",1
    ev.update(category=cat,mitre=mitre,severity=sev,risk=min(100,sev*10+(10 if ev["src_scope"]=="public" and ev.get("action")=="blocked" else 0)))
    return ev

def parse_suricata(line):
    if '"event_type"' not in line: return None
    try: f=json.loads(line[line.index("{"):])
    except Exception: return None
    alert=f.get("alert",{}) or {}
    return {"vendor":"suricata","action":"blocked" if alert.get("action")=="blocked" else "info",
      "src_ip":f.get("src_ip",""),"dst_ip":f.get("dest_ip",""),"src_port":f.get("src_port"),"dst_port":f.get("dest_port"),
      "protocol":f.get("proto",""),"country":"","threat":alert.get("signature",""),
      "message":alert.get("signature") or f.get("event_type","suricata"),"raw":line}
def parse_zeek(line):
    if '"id.orig_h"' not in line and '"orig_h"' not in line: return None
    try: f=json.loads(line[line.index("{"):])
    except Exception: return None
    return {"vendor":"zeek","action":"info","src_ip":f.get("id.orig_h") or f.get("orig_h",""),
      "dst_ip":f.get("id.resp_h") or f.get("resp_h",""),"src_port":f.get("id.orig_p") or f.get("orig_p"),
      "dst_port":f.get("id.resp_p") or f.get("resp_p"),"protocol":f.get("proto",""),"country":"",
      "threat":"","message":f.get("service") or "zeek conn","raw":line}
def parse_pfsense(line):
    if "filterlog" not in line: return None
    ips=IP_RE.findall(line); ports=re.findall(r",(\d{1,5}),(\d{1,5}),",line)
    return {"vendor":"pfsense/opnsense","action":_action_from(line),"src_ip":ips[0] if ips else "",
      "dst_ip":ips[1] if len(ips)>1 else "","src_port":int(ports[0][0]) if ports else None,
      "dst_port":int(ports[0][1]) if ports else None,"protocol":"TCP" if ",tcp," in line.lower() else "",
      "country":"","threat":"","message":"filterlog","raw":line}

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
            cols=[r[1] for r in self.db.execute("PRAGMA table_info(events)")]
            for col,typ in [("severity","INTEGER DEFAULT 1"),("category","TEXT"),("mitre","TEXT"),
                            ("service","TEXT"),("src_scope","TEXT"),("risk","INTEGER DEFAULT 10")]:
                if col not in cols: self.db.execute(f"ALTER TABLE events ADD COLUMN {col} {typ}")
            self.db.execute("""CREATE TABLE IF NOT EXISTS cases(
                id INTEGER PRIMARY KEY, created TEXT, title TEXT, severity TEXT DEFAULT 'medium',
                status TEXT DEFAULT 'open', assignee TEXT DEFAULT '', notes TEXT DEFAULT '', event_ref TEXT DEFAULT '')""")
            self.db.commit()

    def add(self, ev, ts=None):
        ts = ts or datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self.lock:
            if "severity" not in ev: enrich(ev)
            self.db.execute(
                "INSERT INTO events(ts,vendor,action,src_ip,dst_ip,src_port,dst_port,protocol,country,threat,message,raw,severity,category,mitre,service,src_scope,risk)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts, ev["vendor"], ev["action"], ev["src_ip"], ev["dst_ip"], ev["src_port"],
                 ev["dst_port"], ev["protocol"], ev["country"], ev["threat"], ev["message"], ev["raw"],
                 ev.get("severity",1),ev.get("category",""),ev.get("mitre",""),ev.get("service",""),ev.get("src_scope",""),ev.get("risk",10)))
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
    for r in store.query("SELECT src_ip,COUNT(*) c FROM events WHERE ts>=? AND category='threat-intel' GROUP BY src_ip",(hour_ago,)):
        alerts.append({"rule":"threat-intel-hit","severity":"critical","mitre":"Command and Control · T1071",
                       "detail":f"{r['src_ip']} matched threat intel ({r['c']} events/hour)"})
    for r in store.query("SELECT src_ip,dst_ip,COUNT(*) c FROM events WHERE ts>=? AND src_ip!='' AND dst_ip!='' GROUP BY src_ip,dst_ip HAVING c>=?",(hour_ago,a.get("beacon_events",30))):
        alerts.append({"rule":"possible-beaconing","severity":"high","mitre":"Command and Control · T1071",
                       "detail":f"{r['src_ip']} → {r['dst_ip']} repeated {r['c']} times/hour (check beaconing)"})
    for r in store.query("SELECT src_ip,dst_port,COUNT(*) c FROM events WHERE ts>=? AND action='blocked' AND dst_port IN (23,445,3389,5900,6379,27017) GROUP BY src_ip,dst_port HAVING c>=5",(hour_ago,)):
        alerts.append({"rule":"high-risk-port","severity":"high","mitre":"Lateral Movement · T1021",
                       "detail":f"{r['src_ip']} blocked {r['c']}× on high-risk port {r['dst_port']}"})
    for a2 in alerts:
        a2.setdefault("severity","medium"); a2.setdefault("mitre","")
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
        "unique_src": one("SELECT COUNT(DISTINCT src_ip) c FROM events WHERE ts>=?"),
        "critical_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND severity>=8"),
        "auth_fail_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='authentication'"),
        "intel_24h": one("SELECT COUNT(*) c FROM events WHERE ts>=? AND category='threat-intel'"),
        "top_dst": store.query("SELECT dst_ip k,COUNT(*) c FROM events WHERE ts>=? AND dst_ip!='' GROUP BY dst_ip ORDER BY c DESC LIMIT 10",(day_ago,)),
        "protocols": store.query("SELECT protocol k,COUNT(*) c FROM events WHERE ts>=? AND protocol!='' GROUP BY protocol ORDER BY c DESC",(day_ago,)),
        "categories": store.query("SELECT category k,COUNT(*) c FROM events WHERE ts>=? AND category!='' GROUP BY category ORDER BY c DESC",(day_ago,)),
        "mitre": store.query("SELECT mitre k,COUNT(*) c FROM events WHERE ts>=? AND mitre!='' GROUP BY mitre ORDER BY c DESC LIMIT 10",(day_ago,)),
        "severity": store.query("SELECT severity k,COUNT(*) c FROM events WHERE ts>=? GROUP BY severity ORDER BY severity",(day_ago,)),
        "actions": store.query("SELECT action k,COUNT(*) c FROM events WHERE ts>=? GROUP BY action",(day_ago,)),
        "open_cases": store.query("SELECT COUNT(*) c FROM cases WHERE status!='closed'")[0]["c"],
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
    INTEL["ips"].add("203.0.113.200")
    for _ in range(6):
        ev=parse_line('kernel: [WAN_LOCAL-10000-D] DESCR="Block all" SRC=203.0.113.200 DST=192.168.10.10 PROTO=TCP SPT=41000 DPT=443')
        store.add(ev,ts=(now-timedelta(minutes=2)).isoformat(timespec="seconds"))
    with store.lock:
        store.db.execute("INSERT INTO cases(created,title,severity,status,assignee,notes) VALUES(?,?,?,?,?,?)",
          (now.isoformat(timespec="seconds"),"Investigate scanner 203.0.113.99","high","open","","Demo case — port scan + auth failures"))
        store.db.commit()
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
PAGE = '<!doctype html><html><head><meta charset=utf-8><title>KirraWatch — SIEM</title>\n<link rel=icon href=/icon.webp><meta name=viewport content="width=device-width,initial-scale=1">\n<style>\n*{box-sizing:border-box}body{font-family:system-ui,sans-serif;background:#17102b;color:#f4f1ff;margin:0}\nheader{display:flex;gap:14px;align-items:center;padding:14px 20px;background:linear-gradient(90deg,#241a45,#3b2566);border-bottom:2px solid #f2c14e;position:sticky;top:0;z-index:5}\nheader img{width:46px;height:46px;border-radius:11px}h1{margin:0;color:#f2c14e;font-size:26px}.sub{color:#cbbfff;font-size:13px}\nnav{display:flex;gap:8px;flex-wrap:wrap;padding:12px 20px 0}nav button,.btn{background:#2d1f57;color:#fff;border:1px solid #57439a;border-radius:10px;padding:9px 14px;cursor:pointer}\nnav button.on{background:#f2c14e;color:#241a45;font-weight:700}main{padding:16px 20px 40px;max-width:1500px;margin:auto}\n.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px}.card{background:#241a45;border:1px solid #3a2d66;border-radius:14px;padding:15px}\n.card b{font-size:30px;color:#f2c14e}.card.red b{color:#ff8a8e}.card.green b{color:#8ee6a8}\n.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-top:12px}\ntable{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:6px;text-align:left;border-bottom:1px solid #3a2d66;vertical-align:top}\n.bar{display:flex;align-items:flex-end;gap:2px;height:95px}.bar div{background:#7b5cff;flex:1;min-height:3px;border-radius:3px 3px 0 0}\n.hbar{height:10px;background:#17102b;border-radius:6px;overflow:hidden}.hbar i{display:block;height:100%;background:linear-gradient(90deg,#7b5cff,#f2c14e)}\ninput,select,textarea{background:#17102b;color:#fff;border:1px solid #57439a;border-radius:8px;padding:8px;margin:3px}\n.alert{background:#4a1f2b;border-left:5px solid #e5484d;padding:11px;border-radius:9px;margin:7px 0}.alert.high{border-color:#f2c14e;background:#45351c}\nsmall,.muted{color:#b9aede}.blocked{color:#ff8a8e}.allowed{color:#8ee6a8}.pill{background:#3b2566;border-radius:20px;padding:2px 9px;font-size:12px}\n.tab{display:none}.tab.on{display:block}code{word-break:break-all;color:#ffe9a8}.donut{width:150px;height:150px;border-radius:50%;margin:auto;display:grid;place-items:center}\n.donut span{background:#241a45;width:92px;height:92px;border-radius:50%;display:grid;place-items:center;text-align:center;font-weight:700}\n@media(max-width:700px){main{padding:12px}h1{font-size:21px}}\n</style></head><body>\n<header><img src=/icon.webp><div><h1>KirraWatch</h1><div class=sub>Lightweight SIEM / SOC for home lab &amp; small business · UniFi · Sophos · pfSense · Suricata · Zeek · <span id=mode>LAN only</span></div></div>\n<div style="margin-left:auto"><span class=pill id=clock></span> <a href=/logout style="color:#f2c14e">Logout</a></div></header>\n<nav id=nav></nav><main>\n<section class="tab on" id=t-overview><div id=alerts></div><div class=cards id=cards></div>\n<div class=grid>\n<div class=card><h3>Events per hour (24h)</h3><div class=bar id=timeline></div><small>Hover a bar for count</small></div>\n<div class=card><h3>Action mix</h3><div class=donut id=donut><span id=donutTxt></span></div><div id=actions></div></div>\n<div class=card><h3>MITRE ATT&amp;CK</h3><div id=mitre></div></div>\n<div class=card><h3>Categories</h3><div id=categories></div></div>\n<div class=card><h3>Top source IPs</h3><div id=top_src></div></div>\n<div class=card><h3>Top destinations</h3><div id=top_dst></div></div>\n<div class=card><h3>Top ports / services</h3><div id=top_ports></div></div>\n<div class=card><h3>Top countries</h3><div id=top_countries></div></div>\n<div class=card><h3>Protocols &amp; vendors</h3><div id=proto></div></div>\n<div class=card><h3>Severity (1–10)</h3><div id=severity></div></div>\n</div></section>\n\n<section class=tab id=t-events><div class=card><h3>Event search / threat hunting</h3>\n<input id=q placeholder="text / IP / threat" size=28>\n<select id=action><option value="">all actions</option><option>blocked</option><option>allowed</option><option>info</option></select>\n<select id=vendor><option value="">all vendors</option><option>udm</option><option>sophos</option><option>pfsense/opnsense</option><option>suricata</option><option>zeek</option><option>generic</option></select>\n<select id=minsev><option value=0>any severity</option><option value=5>severity ≥5</option><option value=8>severity ≥8 critical</option></select>\n<input id=country placeholder="country" size=9><input id=port placeholder="port" size=7>\n<button class=btn onclick=loadEvents()>Search</button>\n<a class=btn href="/api/export.csv">Export CSV</a> <a class=btn href="/api/events?limit=1000">Export JSON</a>\n<div style="overflow:auto"><table id=events></table></div></div></section>\n\n<section class=tab id=t-cases><div class=card><h3>Cases / incidents (TheHive-style, built in)</h3>\n<input id=caseTitle placeholder="Case title" size=42>\n<select id=caseSev><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select>\n<input id=caseAssignee placeholder="assignee"><button class=btn onclick=addCase()>Create case</button>\n<table id=cases></table></div></section>\n\n<section class=tab id=t-intel><div class=grid>\n<div class=card><h3>Threat intelligence</h3><p class=muted>Manual / MISP-style indicator list. Matching source or destination raises critical alert + MITRE C2.</p>\n<textarea id=intelIps rows=8 style="width:96%" placeholder="One IP or CIDR per line"></textarea><br>\n<button class=btn onclick=saveIntel()>Save indicators</button> <span id=intelMsg></span></div>\n<div class=card><h3>Detection rules</h3><div id=rules></div><small>Thresholds in Settings. Rules: block spike, port scan, auth brute force, threat-intel hit, possible beaconing, high-risk ports.</small></div>\n</div></section>\n\n<section class=tab id=t-integrations><div class=card><h3>Wazuh SIEM/XDR (optional advanced)</h3>\n<p><small id=wazuh_warn></small></p><p>Status: <b id=wazuh_state>loading…</b> · <span id=wazuh_health></span></p>\n<label>Manager address <input id=w_manager placeholder="192.0.2.50"></label>\n<label><input type=checkbox id=w_forward> Forward events (syslog/CEF)</label>\n<label>Forward to <input id=w_fhost size=14> : <input id=w_fport size=5></label>\n<p><button class=btn onclick=wazuhInstall()>Install Wazuh one-click</button>\n<button class=btn onclick=wazuhSave()>Save</button><button class=btn onclick=wazuhTest()>Test send</button>\n<a id=wazuh_link href=# target=_blank rel=noopener><button class=btn type=button>Open Wazuh dashboard</button></a></p>\n<p><small id=wazuh_msg></small></p>\n<details><summary>Agent install commands</summary><p>Debian:<br><code id=w_agent_deb></code></p><p>Windows:<br><code id=w_agent_win></code></p></details></div>\n<div class=grid id=integrations></div></section>\n\n<section class=tab id=t-settings><div class=grid>\n<div class=card><h3>Configuration GUI</h3>\n<label>Retention days <input id=cfgRetention type=number></label><br>\n<label>Webhook URL <input id=cfgWebhook size=38 placeholder="https://…"></label><br>\n<label>Block spike /min <input id=cfgBlock type=number></label><br>\n<label>Scan distinct ports/hr <input id=cfgScan type=number></label><br>\n<label>Auth failures/hr <input id=cfgAuth type=number></label><br>\n<label>Beacon repeats/hr <input id=cfgBeacon type=number></label><br>\n<button class=btn onclick=saveCfg()>Save settings</button> <span id=cfgMsg></span>\n<p class=muted>Syslog UDP/TCP 5514 · Web 8767 · Native systemd or Docker · KirraNAS app-store ready. Login: set auth password hash in config.json (see README); empty = LAN no-login demo/dev only, never port-forward.</p></div>\n<div class=card><h3>Point devices here</h3><p><b>UniFi UDM:</b> Settings → System → Advanced → Remote Logging, server = this host, port 5514.</p>\n<p><b>Sophos:</b> Log settings → Syslog server, UDP 5514, Firewall/IPS/Auth.</p>\n<p><b>pfSense/OPNsense:</b> remote syslog filterlog to 5514.</p>\n<p><b>Suricata/Zeek:</b> forward EVE JSON / conn JSON lines by syslog or file tail to 5514 TCP.</p></div>\n</div></section>\n</main><script>\nconst esc=s=>String(s??\'\').replace(/[&<>"]/g,c=>({\'&\':\'&amp;\',\'<\':\'&lt;\',\'>\':\'&gt;\',\'"\':\'&quot;\'}[c]));\nconst tabs=[[\'overview\',\'Overview\'],[\'events\',\'Events / Hunt\'],[\'cases\',\'Cases\'],[\'intel\',\'Threat Intel & Rules\'],[\'integrations\',\'Integrations\'],[\'settings\',\'Settings\']];\nnav.innerHTML=tabs.map(t=>`<button data-t=${t[0]} onclick="show(\'${t[0]}\')">${t[1]}</button>`).join(\'\');\nfunction show(id){document.querySelectorAll(\'.tab\').forEach(x=>x.classList.toggle(\'on\',x.id==\'t-\'+id));\n document.querySelectorAll(\'#nav button\').forEach(b=>b.classList.toggle(\'on\',b.dataset.t==id));\n if(id==\'cases\')loadCases(); if(id==\'integrations\'){wazuhLoad();loadIntegrations()} if(id==\'settings\'||id==\'intel\')loadCfg();}\nshow(\'overview\');setInterval(()=>clock.textContent=new Date().toLocaleTimeString(),1000);\nfunction bars(id,data){const m=Math.max(1,...data.map(r=>r.c));\n document.getElementById(id).innerHTML=data.map(r=>`<div style="margin:7px 0"><div style="display:flex;justify-content:space-between"><span>${esc(r.k)}</span><b>${r.c}</b></div><div class=hbar><i style="width:${r.c/m*100}%"></i></div></div>`).join(\'\')||\'<span class=muted>no data yet — point syslog here or run --demo</span>\'}\nasync function load(){const s=await(await fetch(\'/api/stats\')).json();\n cards.innerHTML=[[\'Events 24h\',s.events_24h,\'\'],[\'Blocked\',s.blocked_24h,\'red\'],[\'Allowed\',s.allowed_24h,\'green\'],[\'Threats\',s.threats_24h,\'red\'],[\'Critical ≥8\',s.critical_24h,\'red\'],[\'Auth failures\',s.auth_fail_24h,\'\'],[\'Intel hits\',s.intel_24h,\'red\'],[\'Unique sources\',s.unique_src,\'\'],[\'Open cases\',s.open_cases,\'\']]\n .map(x=>`<div class="card ${x[2]}">${x[0]}<br><b>${x[1]}</b></div>`).join(\'\');\n bars(\'top_src\',s.top_src);bars(\'top_dst\',s.top_dst);bars(\'top_ports\',s.top_dst_ports);bars(\'top_countries\',s.top_countries);\n bars(\'mitre\',s.mitre);bars(\'categories\',s.categories);bars(\'severity\',s.severity);\n bars(\'proto\',[...s.protocols,...s.vendors]);bars(\'actions\',s.actions);\n const tot=Math.max(1,s.events_24h),bp=s.blocked_24h/tot*100,ap=s.allowed_24h/tot*100;\n donut.style.background=`conic-gradient(#e5484d 0 ${bp}%,#3ddc84 ${bp}% ${bp+ap}%,#7b5cff ${bp+ap}% 100%)`;\n donutTxt.innerHTML=`${Math.round(bp)}%<br><small>blocked</small>`;\n const max=Math.max(1,...s.timeline.map(t=>t.c));\n timeline.innerHTML=s.timeline.map(t=>`<div title="${t.h}:00 ${t.c} events, ${t.b||0} blocked" style="height:${Math.max(3,t.c/max*100)}%"></div>`).join(\'\');\n alerts.innerHTML=(s.alerts||[]).map(a=>`<div class="alert ${esc(a.severity)}"><b>${esc(a.rule)}</b> <span class=pill>${esc(a.severity)}</span> ${esc(a.detail)}<br><small>${esc(a.mitre||\'\')}</small></div>`).join(\'\');\n rules.innerHTML=(s.alerts||[]).length?alerts.innerHTML:\'<span class=muted>No active alerts</span>\';loadEvents();}\nasync function loadEvents(){const p=new URLSearchParams({q:q.value,action:action.value,vendor:vendor.value,min_severity:minsev.value,country:country.value,port:port.value,limit:200});\n const ev=await(await fetch(\'/api/events?\'+p)).json();\n events.innerHTML=\'<tr><th>Time</th><th>Sev</th><th>Vendor</th><th>Action</th><th>Source</th><th>Dest</th><th>Port/Service</th><th>Category / MITRE</th><th>Message</th></tr>\'+\n ev.map(e=>`<tr><td>${esc(e.ts)}</td><td><b>${esc(e.severity)}</b></td><td>${esc(e.vendor)}</td><td class=${esc(e.action)}>${esc(e.action)}</td><td>${esc(e.src_ip)}<br><small>${esc(e.src_scope)} ${esc(e.country)}</small></td><td>${esc(e.dst_ip)}</td><td>${esc(e.dst_port??\'\')} ${esc(e.service)}</td><td>${esc(e.category)}<br><small>${esc(e.mitre)}</small></td><td>${esc(e.message)}</td></tr>`).join(\'\');}\nasync function post(path,body){const r=await fetch(path,{method:\'POST\',headers:{\'Content-Type\':\'application/json\',\'X-KirraWatch\':\'1\'},body:JSON.stringify(body||{})});return r.json()}\nasync function loadCases(){const cs=await(await fetch(\'/api/cases\')).json();\n cases.innerHTML=\'<tr><th>#</th><th>Title</th><th>Severity</th><th>Status</th><th>Assignee</th><th>Created</th><th></th></tr>\'+\n cs.map(c=>`<tr><td>${c.id}</td><td>${esc(c.title)}<br><small>${esc(c.notes)}</small></td><td>${esc(c.severity)}</td><td>${esc(c.status)}</td><td>${esc(c.assignee)}</td><td>${esc(c.created)}</td>\n <td><button class=btn onclick="caseStatus(${c.id},\'investigating\')">Investigate</button> <button class=btn onclick="caseStatus(${c.id},\'closed\')">Close</button></td></tr>`).join(\'\');}\nasync function addCase(){await post(\'/api/cases\',{title:caseTitle.value,severity:caseSev.value,assignee:caseAssignee.value});caseTitle.value=\'\';loadCases();load()}\nasync function caseStatus(id,status){await post(\'/api/cases/status\',{id,status});loadCases();load()}\nasync function loadCfg(){const c=await(await fetch(\'/api/config\')).json();\n cfgRetention.value=c.retention_days;cfgWebhook.value=c.webhook_url||\'\';cfgBlock.value=c.alerts.block_rate_per_min;\n cfgScan.value=c.alerts.scan_distinct_ports;cfgAuth.value=c.alerts.auth_failures;cfgBeacon.value=c.alerts.beacon_events;\n intelIps.value=[...(c.threat_intel.ips||[]),...(c.threat_intel.cidrs||[])].join(\'\\n\');\n mode.textContent=c.auth_enabled?\'login enabled · LAN only\':\'LAN only · no login (set password hash)\';}\nasync function saveCfg(){const d=await post(\'/api/config\',{retention_days:+cfgRetention.value,webhook_url:cfgWebhook.value,\n alerts:{block_rate_per_min:+cfgBlock.value,scan_distinct_ports:+cfgScan.value,auth_failures:+cfgAuth.value,beacon_events:+cfgBeacon.value}});\n cfgMsg.textContent=d.message||d.error||\'\';load()}\nasync function saveIntel(){const lines=intelIps.value.split(/\\s+/).filter(Boolean);\n const d=await post(\'/api/config\',{threat_intel:{ips:lines.filter(x=>!x.includes(\'/\')),cidrs:lines.filter(x=>x.includes(\'/\'))}});\n intelMsg.textContent=d.message||d.error||\'\'}\nasync function loadIntegrations(){const c=await(await fetch(\'/api/config\')).json();\n const info={graylog:\'Log search/pipelines (Graylog Open)\',elastic:\'Elastic Security search/detections\',security_onion:\'NSM bundle Suricata+Zeek+Elastic\',velociraptor:\'Endpoint DFIR hunts (VQL)\',thehive:\'Case management (built-in cases also included)\',misp:\'Threat intel indicators/feeds\',suricata:\'IDS EVE JSON parser built in\',zeek:\'Conn JSON parser built in\',splunk:\'HEC/syslog forward target (roadmap)\'};\n integrations.innerHTML=Object.entries(info).map(([k,v])=>`<div class=card><h3>${k}</h3><p class=muted>${v}</p>\n <label><input type=checkbox id=int_${k} ${c.integrations?.[k]?.enabled?\'checked\':\'\'}> enabled</label>\n <input id=inturl_${k} placeholder="https://host" value="${esc(c.integrations?.[k]?.url||\'\')}" size=24>\n <button class=btn onclick="saveInt(\'${k}\')">Save</button>\n ${c.integrations?.[k]?.url?`<a href="${esc(c.integrations[k].url)}" target=_blank rel=noopener style="color:#f2c14e">Open</a>`:\'\'}</div>`).join(\'\');}\nasync function saveInt(k){const c=await(await fetch(\'/api/config\')).json();c.integrations=c.integrations||{};\n c.integrations[k]={enabled:document.getElementById(\'int_\'+k).checked,url:document.getElementById(\'inturl_\'+k).value};\n await post(\'/api/config\',{integrations:c.integrations});loadIntegrations()}\nasync function wazuhLoad(){const w=await(await fetch(\'/api/wazuh\')).json();\n wazuh_state.textContent=w.state+(w.installed?\' · installed\':\'\');wazuh_warn.textContent=w.resource_warning+\' \'+w.password_warning;\n wazuh_health.textContent=w.health?(\'dashboard \'+(w.health.reachable?\'reachable\':\'not reachable\')):\'\';\n w_manager.value=w.manager_host||\'\';w_forward.checked=!!w.forward_enabled;w_fhost.value=w.forward_host||\'127.0.0.1\';w_fport.value=w.forward_port||514;\n wazuh_link.href=w.dashboard_url;w_agent_deb.textContent=w.agent_debian;w_agent_win.textContent=w.agent_windows;}\nasync function wazuhPost(path,body){const d=await post(path,body);wazuh_msg.textContent=d.message||d.error||JSON.stringify(d);wazuhLoad();return d}\nfunction wazuhInstall(){if(confirm(\'Install Wazuh? Needs 4GB+ RAM.\'))wazuhPost(\'/api/wazuh/install\',{manager_host:w_manager.value})}\nfunction wazuhSave(){wazuhPost(\'/api/wazuh/settings\',{manager_host:w_manager.value,forward_enabled:w_forward.checked,forward_host:w_fhost.value,forward_port:parseInt(w_fport.value)||514})}\nfunction wazuhTest(){wazuhPost(\'/api/wazuh/test\',{})}\nload();loadCfg();setInterval(load,30000);\n</script></body></html>\n'
def hash_password(pw,salt=None):
    salt=salt or secrets.token_hex(16)
    h=hashlib.pbkdf2_hmac("sha256",pw.encode(),bytes.fromhex(salt),200000).hex()
    return f"pbkdf2${salt}${h}"
def check_password(pw,stored):
    try:
        _,salt,h=stored.split("$"); return hmac.compare_digest(hash_password(pw,salt).split("$")[2],h)
    except Exception: return False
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
                if q.get("min_severity", ["0"])[0] not in ("","0"):
                    where.append("severity>=?"); args.append(int(q["min_severity"][0]))
                if q.get("country", [""])[0]:
                    where.append("country=?"); args.append(q["country"][0].upper())
                if q.get("port", [""])[0]:
                    where.append("dst_port=?"); args.append(int(q["port"][0]))
                limit = min(int(q.get("limit", ["100"])[0] or 100), 1000)
                rows = store.query(
                    f"SELECT ts,vendor,action,src_ip,dst_ip,src_port,dst_port,protocol,country,threat,message,severity,category,mitre,service,src_scope,risk"
                    f" FROM events WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ?", args + [limit])
                return self._send(200, rows)
            if u.path == "/api/cases":
                return self._send(200, store.query("SELECT * FROM cases ORDER BY id DESC LIMIT 200"))
            if u.path == "/api/config":
                safe={k:cfg.get(k) for k in ("web_port","syslog_port","syslog_udp","syslog_tcp","retention_days","webhook_url","alerts","threat_intel","integrations")}
                safe["auth_enabled"]=bool(cfg.get("auth",{}).get("password_hash")); safe["demo"]=demo
                return self._send(200,safe)
            if u.path == "/api/export.csv":
                rows=store.query("SELECT ts,vendor,action,severity,category,mitre,src_ip,dst_ip,dst_port,service,country,message FROM events ORDER BY id DESC LIMIT 5000")
                out=io.StringIO(); w=csv.DictWriter(out,fieldnames=list(rows[0].keys()) if rows else ["ts"]); w.writeheader(); w.writerows(rows)
                return self._send(200,out.getvalue(),"text/csv")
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
            if not (u.path.startswith("/api/wazuh/") or u.path in ("/api/cases","/api/cases/status","/api/config")):
                return self._send(404, {"error": "not found"})
            if not self._guard():
                return self._send(403, {"error": "cross-site POST blocked"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
            except Exception:
                body = {}
            if u.path == "/api/cases":
                title=str(body.get("title","")).strip()
                if not title: return self._send(400,{"error":"title required"})
                with store.lock:
                    cur=store.db.execute("INSERT INTO cases(created,title,severity,status,assignee,notes,event_ref) VALUES(?,?,?,?,?,?,?)",
                      (datetime.now(timezone.utc).isoformat(timespec="seconds"),title,body.get("severity","medium"),"open",body.get("assignee",""),body.get("notes",""),body.get("event_ref","")))
                    store.db.commit(); cid=cur.lastrowid
                return self._send(200,{"ok":True,"id":cid})
            if u.path == "/api/cases/status":
                with store.lock:
                    store.db.execute("UPDATE cases SET status=? WHERE id=?",(body.get("status","open"),int(body.get("id",0)))); store.db.commit()
                return self._send(200,{"ok":True})
            if u.path == "/api/config":
                for k in ("retention_days","webhook_url"):
                    if k in body: cfg[k]=body[k]
                if "alerts" in body: cfg["alerts"]={**cfg.get("alerts",{}),**body["alerts"]}
                if "threat_intel" in body:
                    cfg["threat_intel"]={**cfg.get("threat_intel",{}),**body["threat_intel"]}; set_intel(cfg)
                if "integrations" in body: cfg["integrations"]=body["integrations"]
                saved=save_config(cfg,cfg_path) if cfg_path else False
                return self._send(200,{"ok":True,"saved":saved,"message":"Settings saved."})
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
        cfg.update({k: v for k, v in user.items() if k not in ("alerts", "wazuh", "auth", "threat_intel", "integrations")})
        cfg["alerts"] = {**DEFAULT_CONFIG["alerts"], **user.get("alerts", {})}
        cfg["wazuh"] = {**DEFAULT_CONFIG["wazuh"], **user.get("wazuh", {})}
        cfg["auth"] = {**DEFAULT_CONFIG["auth"], **user.get("auth", {})}
        cfg["threat_intel"] = {**DEFAULT_CONFIG["threat_intel"], **user.get("threat_intel", {})}
        cfg["integrations"] = {**DEFAULT_CONFIG["integrations"], **user.get("integrations", {})}
    return cfg

def main():
    ap = argparse.ArgumentParser(description="KirraWatch SIEM dashboard")
    ap.add_argument("--config", default=os.path.join(BASE, "config.json"))
    ap.add_argument("--demo", action="store_true", help="seed sample UDM+Sophos events")
    ap.add_argument("--port", type=int)
    ap.add_argument("--syslog-port", type=int)
    ap.add_argument("--hash-password", help="print pbkdf2 hash for config auth.password_hash and exit")
    args = ap.parse_args()
    if args.hash_password:
        print(hash_password(args.hash_password)); return
    cfg = load_config(args.config); set_intel(cfg)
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
