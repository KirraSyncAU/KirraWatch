#!/usr/bin/env python3
"""Build the KirraWatch live demo from the REAL portal page.

Rasel, 28 Dec 2026: "live demo doesn't look like our portal" — the demo must
reflect the portal exactly (layout, top menu, submenus, Dashboard, themes),
with sample data only.

How: seed a throwaway store with sample data, render the real portal page
(app.render_page), capture the real API JSON responses from a demo-mode
handler, and embed them behind a fetch() stub. Every tab/menu/submenu/
dashboard/theme behaves exactly like the portal; POST actions return a
plain-English "sample" result and change nothing real. No real device,
IP, hostname or token is included (documentation IPs / demo-* names only).

Run after any portal change (Kirra update SOP):
    python3 tools/build_demo.py
Writes demo/index.html and docs/demo/index.html (identical, GitHub Pages).
"""
import json, os, re, sys, tempfile, threading, urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
import app  # noqa: E402

GETS = [
    "/api/stats", "/api/events?limit=60", "/api/cases", "/api/agent-actions",
    "/api/action-needed", "/api/patch/status", "/api/security/status",
    "/api/notifications", "/api/os-logs", "/api/os-logs/weekly",
    "/api/ticketing", "/api/filter-options", "/api/apps", "/api/agent-status",
    "/api/alerts/suppressions", "/api/forwarder", "/api/config", "/api/wazuh",
    "/api/wazuh/health", "/api/wazuh/setup",
    "/api/investigate?kind=auth", "/api/investigate?kind=p2p",
    "/api/investigate?kind=unknown", "/api/investigate?kind=vuln",
    "/api/investigate?kind=scan", "/api/investigate?kind=all",
]


def seed_extra(store):
    """Sample OS logs, apps, agent actions/status and a checklist case so
    every portal tab has something real-shaped to show."""
    now = datetime.now(timezone.utc)
    def ts(mins):
        return (now - timedelta(minutes=mins)).isoformat(timespec="seconds")
    os_rows = [
        ("demo-office-pc", "windows", "Security", "4625", "authentication", 7,
         "Failed logon for demo-user", "A Windows logon failed — check whether it was expected."),
        ("demo-office-pc", "windows", "System", "7045", "service", 4,
         "A service was installed in the system", "New Windows service installed — confirm it is known software."),
        ("demo-server", "linux", "sshd", "", "authentication", 7,
         "Failed password for invalid user admin from 203.0.113.44", "SSH login failed — repeats need a Case."),
        ("demo-server", "linux", "systemd", "", "system", 3,
         "Started KirraWatch Agent", "The KirraWatch agent service started normally."),
        ("demo-mac", "macos", "com.apple.authd", "", "authentication", 4,
         "Authentication event (sample)", "macOS authentication event; Apple may redact private values."),
    ]
    with store.lock:
        for i, (dev, osk, chan, code, cat, sev, msg, expl) in enumerate(os_rows):
            store.db.execute(
                "INSERT INTO events(ts,vendor,action,severity,category,device,os,os_channel,"
                "event_code,user_name,message,explanation,raw,source,format) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts(20 + i * 17), "os-log", "info", sev, cat, dev, osk, chan, code,
                 "demo-user", msg, expl, msg + " (sample)", "KirraWatch Agent", "os-log"))
        apps = [
            ("demo-office-pc", "windows", "ShareX", "ShareX Team", "16.1.0", 68, 27,
             ["Starts at logon"], "review", {"winget_id": "ShareX.ShareX",
             "install_location": "C:\\Program Files\\ShareX", "startup_name": "ShareX"}),
            ("demo-office-pc", "windows", "Old Toolbar Helper", "Unknown", "2.1", 840, 92,
             ["Not used for 410 days", "Starts at logon", "Bundled toolbar"], "review", {}),
            ("demo-office-pc", "windows", "Office Suite", "Example Co", "16.0", 4200, 18,
             ["Used yesterday"], "keep", {}),
            ("demo-server", "linux", "curl", "curl project", "7.88", 3, 5, [], "keep", {}),
        ]
        for dev, osk, name, pub, ver, size, score, reasons, status, raw in apps:
            store.db.execute(
                "INSERT INTO installed_apps(device_key,device,os,app_key,name,publisher,version,"
                "size_mb,suggestion_score,reasons,status,first_seen,last_seen,raw) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (dev, dev, osk, name.lower(), name, pub, ver, size, score,
                 json.dumps(reasons), status, ts(60), ts(5), json.dumps(raw)))
        actions = [
            ("demo-server", "backup_check", "completed",
             "KirraWatch Agent — demo-server checked backups: all verified (sample)"),
            ("demo-office-pc", "apps_inventory", "completed",
             "KirraWatch Agent — demo-office-pc sent installed-apps inventory: 3 apps (sample)"),
            ("demo-office-pc", "patch_sample", "waiting",
             "KirraWatch Agent — demo-office-pc security updates waiting for your consent (sample)"),
        ]
        for i, (dev, act, status, head) in enumerate(actions):
            store.db.execute(
                "INSERT INTO agent_actions(ts,device,action,status,headline,detail,actor,sample) "
                "VALUES(?,?,?,?,?,?,?,1)",
                (ts(15 + i * 30), dev, act, status, head,
                 json.dumps({"sample": True, "plain": head}), "KirraWatch Agent"))
        for dev, osk in (("demo-office-pc", "windows"), ("demo-server", "linux"),
                         ("demo-mac", "macos")):
            store.db.execute(
                "INSERT INTO agent_status(device_key,device,os,version,interval_minutes,last_seen) "
                "VALUES(?,?,?,?,5,?)", (dev, dev, osk, "0.5.0", ts(3)))
        store.db.execute(
            "INSERT INTO cases(created,updated,title,severity,status,assignee,notes,device,"
            "source,category,evidence,checklist) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (ts(90), ts(30), "Patch demo-office-pc — security updates waiting", "high",
             "open", "demo-user", "Sample case — consent first, verify before closing.",
             "demo-office-pc", "KirraWatch Agent", "vulnerability",
             "6 security updates waiting (sample)",
             json.dumps([{"text": "Consent given", "done": True},
                         {"text": "Dry-run shown", "done": True},
                         {"text": "Patch applied (sample)", "done": False},
                         {"text": "Re-scan verifies 0 pending — then auto-close", "done": False}])))
        store.db.commit()


def capture(store, cfg):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), app.make_handler(store, cfg, demo=True))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    data = {}
    for path in GETS:
        try:
            with urllib.request.urlopen(base + path, timeout=10) as r:
                body = r.read().decode("utf-8", "replace")
            data[path] = json.loads(body)
        except Exception as e:  # keep demo building even if one endpoint shifts
            print(f"  warn: {path} -> {e}")
            data[path] = {"ok": True}
    srv.shutdown()
    def trim(v):
        if isinstance(v, list):
            return [trim(x) for x in v[:40]]
        if isinstance(v, dict):
            return {k: trim(x) for k, x in v.items()}
        return v
    return {k: trim(v) for k, v in data.items()}


STUB = """
<script>
/* KirraWatch DEMO data layer — sample data only. The page above/below is the
   real portal; fetch() is answered from embedded sample JSON so every tab,
   menu, submenu, Dashboard widget and theme behaves exactly like the live
   portal. Actions change nothing real. */
(function(){
 var DATA = __DEMO_DATA__;
 var realFetch = window.fetch ? window.fetch.bind(window) : null;
 function reply(obj){
   var body = JSON.stringify(obj);
   return Promise.resolve(new Response(body,{status:200,
     headers:{"Content-Type":"application/json"}}));
 }
 window.fetch = function(url, opts){
   var u = String(url && url.url ? url.url : url);
   var path = u.replace(/^https?:\\/\\/[^/]+/,"");
   if(path.indexOf("/api/") !== 0){
     return realFetch ? realFetch(url, opts)
       : Promise.reject(new Error("demo: offline"));
   }
   var method = ((opts && opts.method) || "GET").toUpperCase();
   if(method !== "GET"){
     return reply({ok:true, demo:true, sample:true,
       plain:"DEMO sample — nothing was changed on any real device.",
       message:"DEMO sample — nothing was changed on any real device."});
   }
   if(DATA[path]) return reply(DATA[path]);
   var bare = path.split("?")[0];
   for(var k in DATA){ if(k.split("?")[0] === bare) return reply(DATA[k]); }
   return reply({ok:true, demo:true});
 };
})();
</script>
"""

BANNER = ('<div id="kwDemoBanner" style="position:sticky;top:0;z-index:9999;'
          'background:repeating-linear-gradient(45deg,#92400e,#92400e 16px,#78350f 16px,#78350f 32px);'
          'color:#fff;text-align:center;padding:9px 12px;font-weight:700;font-family:system-ui,sans-serif">'
          '🧪 DEMO — SAMPLE DATA ONLY · This is the real KirraWatch portal layout with invented demo devices · '
          'Nothing here is real, no device is patched or rebooted · '
          '<a href="https://github.com/KirraSyncAU/KirraWatch" style="color:#fde68a">Get KirraWatch</a></div>')


def build():
    d = tempfile.mkdtemp(prefix="kirrawatch-demo-")
    store = app.Store(os.path.join(d, "demo.db"))
    app.seed_demo(store)
    seed_extra(store)
    cfg = app.load_config(os.path.join(d, "no-config.json"))
    page = app.render_page(store, cfg)
    data = capture(store, cfg)

    page = page.replace("<title>KirraWatch — SIEM</title>",
                        "<title>KirraWatch — Live Demo (sample data)</title>", 1)
    page = page.replace('<link rel=icon href=/icon.webp>',
                        '<link rel=icon href=icon.webp>', 1)
    page = page.replace('src=/icon.webp', 'src=icon.webp')
    page = page.replace('src=/kirrasync-logo.png', 'src=kirrasync-logo.png')
    page = re.sub(r'src=/help-(\d{2}-[a-z-]+)\.png', r'src=../screenshots/\1.png', page)
    page = page.replace('<a href=/logout style="color:#f2c14e">Logout</a>',
                        '<span class=pill>DEMO</span>', 1)
    # report/pdf/csv links would 404 on Pages: point them at the repo instead
    page = re.sub(r'href="/api/(report\.pdf[^"]*|report\.txt|export\.csv|help\.pdf)"',
                  r'href="https://github.com/KirraSyncAU/KirraWatch" '
                  r'title="Demo: reports generate in the real portal"', page)
    # demo standard: no real LAN addresses/hostnames, even from help text
    page = (page.replace("192.168.11.29", "192.0.2.29")
                .replace("192.168.11.9", "192.0.2.9")
                .replace("ashi-VM-mint", "demo-vm"))
    stub = STUB.replace("__DEMO_DATA__",
                        json.dumps(data).replace("</", "<\\/"))
    page = page.replace("</head>", stub + "</head>", 1)
    page = re.sub(r'(<body[^>]*>)', r'\1' + BANNER, page, count=1)
    for out in ("demo/index.html", "docs/demo/index.html"):
        p = os.path.join(BASE, out)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(page)
        for asset in ("icon.webp", "kirrasync-logo.png"):
            src = os.path.join(BASE, "assets", asset)
            if os.path.exists(src):
                with open(src, "rb") as a, open(os.path.join(os.path.dirname(p), asset), "wb") as b:
                    b.write(a.read())
    print(f"demo built: {len(page)} bytes, {len(data)} sample API responses, "
          "demo/index.html == docs/demo/index.html")
    return page


if __name__ == "__main__":
    build()
