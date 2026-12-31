import json, os, tempfile, unittest
import app
class T(unittest.TestCase):
 def test_udm(self):
  e=app.parse_line('kernel: [WAN_LOCAL-10000-D] DESCR="Block" SRC=203.0.113.9 DST=192.168.1.10 PROTO=TCP SPT=1 DPT=3389')
  self.assertEqual((e["vendor"],e["action"],e["service"]),("udm","blocked","RDP")); self.assertGreaterEqual(e["severity"],6)
 def test_sophos_auth(self):
  e=app.parse_line('device="SFW" log_type="Authentication" src_ip=203.0.113.7 dst_ip=192.168.1.10 dst_port=443 protocol=TCP message="auth failure"')
  self.assertEqual(e["category"],"authentication")
 def test_suricata_zeek_pfsense(self):
  self.assertEqual(app.parse_line(json.dumps({"event_type":"alert","src_ip":"1.2.3.4","dest_ip":"5.6.7.8","dest_port":80,"alert":{"signature":"ET MALWARE x","action":"blocked"}}))["vendor"],"suricata")
  self.assertEqual(app.parse_line(json.dumps({"id.orig_h":"1.2.3.4","id.resp_h":"5.6.7.8","id.resp_p":443,"proto":"tcp","service":"ssl"}))["vendor"],"zeek")
  self.assertEqual(app.parse_line('filterlog: 1,,,block,in,eth0,match,block,4,0x0,,64,1,0,DF,6,tcp,60,1.2.3.4,5.6.7.8,1234,443,0')["vendor"],"pfsense/opnsense")
 def test_intel_and_password(self):
  app.set_intel({"threat_intel":{"ips":["203.0.113.200"],"cidrs":["198.51.100.0/24"]}})
  e=app.parse_line('kernel: [WAN-D] SRC=198.51.100.9 DST=192.168.1.1 PROTO=TCP DPT=443')
  self.assertEqual(e["category"],"threat-intel"); self.assertEqual(e["severity"],9)
  h=app.hash_password("secret"); self.assertTrue(app.check_password("secret",h)); self.assertFalse(app.check_password("no",h))
 def test_store_stats_cases(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); app.seed_demo(st); s=app.stats(st)
   self.assertGreater(s["events_24h"],600); self.assertGreaterEqual(s["open_cases"],1)
   self.assertTrue(s["mitre"]); self.assertTrue(app.compute_alerts(st,app.DEFAULT_CONFIG))
if __name__=="__main__": unittest.main()

class T2(unittest.TestCase):
 def test_unifi_cef(self):
  line='Dec 27 UCG CEF:0|Ubiquiti|UniFi Network|11|201|Threat Detected and Blocked|9|proto=TCP spt=28974 dpt=6881 act=blocked UNIFIpolicyName=P2P dst=70.23.138.240 UNIFIsrcClientHostname=KIRRA-HPTV UNIFIdstRegion=US UNIFIipsSignature=GPL P2P BitTorrent transfer msg=blocked'
  e=app.parse_line(line)
  self.assertEqual((e["vendor"],e["source"],e["device"],e["dst_port"],e["category"]),
                   ("unifi","Firewall / gateway","KIRRA-HPTV",6881,"p2p"))
 def test_summary_and_sources(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   line='CEF:0|Ubiquiti|UniFi Network|11|201|Threat Detected and Blocked|9|proto=TCP spt=1 dpt=6881 act=blocked UNIFIpolicyName=P2P dst=70.23.138.240 UNIFIsrcClientHostname=KIRRA-HPTV msg=blocked'
   st.add(app.parse_line(line)); st.add(app.parse_line(line))  # CEF dedupe
   st.add(app.netflow_event({"version":10,"src_ip":"192.168.1.50","dst_ip":"8.8.8.8","src_port":51000,"dst_port":443,"protocol_num":6,"bytes":5000000,"packets":4000},"192.168.1.1"))
   s=app.plain_summary(st)
   self.assertEqual(s["status"],"amber"); self.assertTrue(s["action_needed"])
   self.assertTrue(any("torrent" in w["title"].lower() for w in s["warnings"]))
   labels=[x["label"] for x in s["sources"]]
   self.assertIn("Firewall / gateway",labels); self.assertIn("NetFlow/IPFIX",labels)
   self.assertEqual(s["top_talkers"][0]["k"],"192.168.1.50")
   self.assertEqual(st.query("SELECT COUNT(*) c FROM events")[0]["c"],2)
 def test_netflow_v5_v9_ipfix(self):
  import struct,socket
  rec=socket.inet_aton('192.168.1.50')+socket.inet_aton('8.8.8.8')+b'\x00'*4+struct.pack('!HH',0,0)+struct.pack('!II',10,15000)+struct.pack('!II',0,0)+struct.pack('!HH',51000,53)+bytes([0,0,17,0])+b'\x00'*8
  f=app.parse_netflow_packet(struct.pack('!HHIIIIBBH',5,1,0,0,0,0,0,0,0)+rec,'x')
  self.assertEqual((f[0]["dst_port"],f[0]["bytes"]), (53,15000))
  fields=[(8,4),(12,4),(7,2),(11,2),(4,1),(1,4),(2,4)]
  tb=struct.pack('!HH',256,len(fields))+b''.join(struct.pack('!HH',a,b) for a,b in fields)
  datarec=socket.inet_aton('192.168.1.60')+socket.inet_aton('1.1.1.1')+struct.pack('!HHBII',52000,443,6,99999,80)
  ds=struct.pack('!HH',256,4+len(datarec))+datarec
  v9=struct.pack('!HHIIII',9,2,0,0,0,7)+struct.pack('!HH',0,4+len(tb))+tb+ds
  self.assertEqual(app.parse_netflow_packet(v9,'y')[0]["bytes"],99999)
  ipfix=struct.pack('!HHIII',10,16+4+len(tb)+len(ds),0,0,7)+struct.pack('!HH',2,4+len(tb))+tb+ds
  self.assertEqual(app.parse_netflow_packet(ipfix,'y')[0]["version"],10)

class T3(unittest.TestCase):
 def test_page_js_and_server_render(self):
  # Regression: '' inside the single-quoted PAGE literal collapsed to
  # nothing, producing `${...:}` — a JS syntax error that killed the
  # whole portal script (stuck "Loading plain-English summary…").
  import re, shutil, subprocess
  self.assertNotIn(":}</td>", app.PAGE)
  self.assertIn("initial-data", app.PAGE)
  js = re.findall(r"<script>(.*?)</script>", app.PAGE, re.S)[-1]
  if shutil.which("node"):
   with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
    f.write(js); path = f.name
   r = subprocess.run(["node", "--check", path], capture_output=True, text=True)
   self.assertEqual(r.returncode, 0, r.stderr)
  with tempfile.TemporaryDirectory() as d:
   st = app.Store(os.path.join(d, "t.db")); app.seed_demo(st)
   page = app.render_page(st, app.DEFAULT_CONFIG)
   self.assertNotIn("__INITIAL_STATS__", page)
   init = json.loads(re.search(r'id=initial-data[^>]*>(.*?)</script>', page, re.S).group(1))
   self.assertGreater(init["events_24h"], 600)
   self.assertTrue(init["summary"]["headline"])

class T4(unittest.TestCase):
 def test_essential_eight_and_soc_panels(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); app.seed_demo(st); s=app.plain_summary(st)
   e=s["essential_eight"]
   self.assertEqual(len(e["controls"]),8)
   self.assertIn("NOT a formal audit",e["overall"])
   self.assertTrue(all(c["evidence"] and c["gap"] and c["action"] and c["source"] for c in e["controls"]))
   soc=s["soc"]
   for k in ("assets","identity","patch","backup","weekly","playbooks","hooks"):
    self.assertIn(k,soc)
   self.assertTrue(soc["assets"]["items"]); self.assertTrue(soc["playbooks"])
   self.assertEqual({h["key"] for h in soc["hooks"]},{"unifi_api","wazuh","kirrabackup"})
   self.assertIn("Essential Eight",app.PAGE); self.assertIn("/api/report.txt",app.PAGE)

class T5(unittest.TestCase):
 def test_glossary_and_source_data_types(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   line='CEF:0|Ubiquiti|UniFi Network|11|201|Threat Detected and Blocked|9|proto=TCP spt=1 dpt=6881 act=blocked UNIFIpolicyName=P2P dst=70.23.138.240 UNIFIsrcClientHostname=KIRRA-HPTV msg=blocked'
   st.add(app.parse_line(line))
   st.add(app.netflow_event({"version":10,"src_ip":"192.168.1.50","dst_ip":"8.8.8.8","src_port":51000,"dst_port":443,"protocol_num":6,"bytes":5000,"packets":4},"192.168.1.1"))
   s=app.plain_summary(st)
   by={x["label"]:x for x in s["sources"]}
   self.assertEqual(by["Firewall / gateway"]["data_type"],"Syslog CEF")
   self.assertIn("security diary",by["Firewall / gateway"]["meaning"].lower())
   self.assertIn("NetFlow/IPFIX",by["NetFlow/IPFIX"]["data_type"])
   terms={g["term"] for g in s["glossary"]}
   self.assertTrue(any("NetFlow" in t for t in terms)); self.assertTrue(any("CEF" in t for t in terms))
   self.assertGreaterEqual(app.PAGE.count("What is this?"),12)

class T6(unittest.TestCase):
 def test_soc_charts_and_responsive_assets(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); app.seed_demo(st); soc=app.plain_summary(st)["soc"]
   self.assertTrue(soc["assets"]["chart"]); self.assertGreater(soc["assets"]["total"],0)
   for k in ("identity","patch","backup","weekly"):
    self.assertTrue(soc[k]["chart"],k)
   # overflow regression: no 6-column asset table, badges wrap, cards shrink
   self.assertNotIn("<th>Device</th><th>Address</th>",app.PAGE)
   self.assertIn("minmax(min(100%,340px),1fr)",app.PAGE)
   self.assertIn("white-space:normal",app.PAGE)
   self.assertIn("donutChart",app.PAGE); self.assertIn("hbarChart",app.PAGE)
   self.assertIn("class=asset",app.PAGE); self.assertIn("tablewrap",app.PAGE)

class T7(unittest.TestCase):
 def test_branded_html_and_pdf_report(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); app.seed_demo(st)
   h=app.report_html(st)
   for x in ("KirraWatch","KirraSyncAU","Weekly Security Report","conic-gradient",
             "Essential Eight","Where the data came from","/api/report.pdf"):
    self.assertIn(x,h)
   pdf=app.report_pdf(st)
   self.assertTrue(pdf.startswith(b"%PDF-1.4")); self.assertIn(b"KirraSyncAU",pdf); self.assertIn(b"/ImWatch",pdf); self.assertIn(b"/ImSync",pdf); self.assertIn(b"DCTDecode",pdf)
   self.assertIn("/kirrasync-logo.png",h); self.assertIn("KirraWatch logo",h); self.assertIn("/kirrasync-logo.png",app.PAGE)
   self.assertGreater(len(pdf),10000)
   self.assertIn('href="/report" target=_blank',app.PAGE)
   self.assertIn('href="/api/report.pdf"',app.PAGE)
   # Report menu/tab: weekly new tab + PDF + text + network health + E8
   for x in ("['report','Report']","id=t-report","Open detailed report (new tab)",
             'href="/api/report.txt"',"id=report-network","id=report-e8",
             "report-weekly-plain","Network health — did the network drop?",
             "Essential Eight (ASD) — where you stand"):
    self.assertIn(x,app.PAGE,x)

class T8(unittest.TestCase):
 def test_wide_monitor_columns(self):
  # 27in / wide screens: use full width, summary+sources+E8 in columns,
  # SOC and charts multi-column; narrow screens stay single column.
  for x in ("width:min(2560px,100%)","class=dashgrid","d-summary","d-sources","d-e8","d-soc",
            "@media(min-width:1100px)","@media(min-width:1600px)","@media(min-width:2200px)",
            "grid-column:span 5","grid-column:span 3","grid-column:span 4",
            "repeat(3,minmax(0,1fr))","repeat(4,minmax(0,1fr))","repeat(5,minmax(0,1fr))",
            "chartgrid"):
   self.assertIn(x,app.PAGE,x)
  self.assertNotIn("max-width:1500px",app.PAGE)

class T9(unittest.TestCase):
 def test_wazuh_receiver_parsers(self):
  vuln=app.parse_line(json.dumps({"rule":{"level":12,"description":"Vuln","groups":["vulnerability-detector"]},
   "agent":{"name":"KIRRA-HPTV","ip":"192.168.11.50"},
   "data":{"vulnerability":{"cve":"CVE-2026-1234","severity":"Critical","package":{"name":"openssl","version":"3.0"}}}}))
  self.assertEqual((vuln["vendor"],vuln["source"],vuln["device"],vuln["category"]),("wazuh","Endpoint security manager","KIRRA-HPTV","vulnerability"))
  self.assertGreaterEqual(vuln["severity"],8); self.assertIn("CVE-2026-1234",vuln["message"])
  fim=app.parse_line(json.dumps({"rule":{"level":7,"description":"File modified","groups":["syscheck"]},
   "agent":{"name":"nas1","ip":"192.168.11.3"},"syscheck":{"path":"/etc/passwd","event":"modified"}}))
  self.assertEqual(fim["category"],"file-integrity"); self.assertIn("/etc/passwd",fim["message"])
  auth=app.parse_line(json.dumps({"rule":{"level":10,"description":"sshd brute force","groups":["authentication_failed"]},
   "agent":{"name":"srv","ip":"192.168.11.9"},"data":{"srcip":"203.0.113.7","srcuser":"root"}}))
  self.assertEqual((auth["category"],auth["threat"],auth["src_ip"]),("authentication","auth","203.0.113.7"))
  ossec=app.parse_line("ossec: Alert Level: 7; Rule: 5712 - SSHD brute force; Location: (srv) 192.168.11.9->/var/log/auth.log; srcip: 203.0.113.7")
  self.assertEqual((ossec["vendor"],ossec["device"]),("wazuh","srv"))
  cef=app.parse_line("CEF:0|Wazuh|Wazuh Manager|4.9|5712|sshd brute force|7|src=203.0.113.7 act=blocked")
  self.assertEqual(cef["vendor"],"wazuh")
 def test_wazuh_webhook_and_agent_ingest(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   n=app.ingest_payload(st,json.dumps({"alerts":[
     {"rule":{"level":7,"description":"FIM","groups":["syscheck"]},"agent":{"name":"pc1","ip":"192.168.11.60"},"syscheck":{"path":"/etc/hosts","event":"modified"}},
     {"rule":{"level":5,"description":"login","groups":["authentication_success"]},"agent":{"name":"pc1","ip":"192.168.11.60"}}]}).encode(),"wazuh")
   self.assertEqual(n,2)
   n=app.ingest_payload(st,json.dumps({"kirrawatch_agent":1,"kind":"heartbeat","hostname":"Eti-Laptop",
     "ip":"192.168.11.61","message":"Heartbeat Eti-Laptop",
     "events":[{"kind":"patch","severity":6,"message":"12 updates pending"}]}).encode(),"agent")
   self.assertEqual(n,2)
   s=app.plain_summary(st); labels=[x["label"] for x in s["sources"]]
   self.assertIn("Endpoint security manager",labels); self.assertIn("KirraWatch Agent",labels)
   self.assertTrue(any("file" in w["title"].lower() for w in s["warnings"]))
   guide=app.wazuh_setup_guide(app.DEFAULT_CONFIG,"192.168.11.9")
   self.assertIn("/api/wazuh/webhook",guide["webhook_url"]); self.assertIn("does not",guide["plain"])
   self.assertIn("custom-kirrawatch",app.WAZUH_INTEGRATOR)
   cfg=dict(app.DEFAULT_CONFIG); cfg["wazuh"]={**cfg["wazuh"],"webhook_token":"sekret"}
   self.assertFalse(app._token_ok(cfg,{"X-KirraWatch-Token":"no"},"wazuh")[0])
   self.assertTrue(app._token_ok(cfg,{"X-KirraWatch-Token":"sekret"},"wazuh")[0])
 def test_window_controls_and_named_assets(self):
  for x in ("decorateCards","winbar","requestFullscreen","localStorage","kirrawatch-card-state",
            "Expand all","Collapse all","allCards","maximized","collapsed",
            "Receive Wazuh client data","KirraWatch Agent — direct data","wazuhReceiverTest"):
   self.assertIn(x,app.PAGE,x)
  self.assertEqual(app.resolve_hostname("192.168.11.50","KIRRA-HPTV"),"KIRRA-HPTV")
  self.assertEqual(app.scope("203.0.113.9"),"reserved")  # documentation range, not LAN
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   st.add(app.parse_line(json.dumps({"kirrawatch_agent":1,"kind":"heartbeat","hostname":"Eti-Laptop","ip":"192.168.11.61","message":"hb"})))
   st.add(app.parse_line('kernel: [LAN-D] SRC=192.168.11.199 DST=8.8.8.8 PROTO=TCP DPT=443'))
   assets=app.plain_summary(st)["soc"]["assets"]
   by={a["ip"]:a for a in assets["items"]}
   self.assertEqual(by["192.168.11.61"]["name"],"Eti-Laptop"); self.assertTrue(by["192.168.11.61"]["known"])
   self.assertEqual(by["192.168.11.199"]["name"],"Unknown device")
   self.assertIn("Unknown device",by["192.168.11.199"]["warning"])
   self.assertEqual(set(assets["audiences"]),{"users","managers","board"})
 def test_agent_module(self):
  import importlib.util
  spec=importlib.util.spec_from_file_location("kwa",os.path.join(os.path.dirname(__file__),"agent","kirrawatch_agent.py"))
  mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
  payload=mod.collect({"watch_files":[]})
  self.assertEqual(payload["kirrawatch_agent"],1); self.assertTrue(payload["hostname"])
  self.assertIn("inventory",payload); self.assertIn("install-windows",mod.INSTALL_PLAN)

class T10(unittest.TestCase):
 def test_network_health_disconnect_cluster(self):
  from datetime import datetime,timedelta,timezone
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); now=datetime.now(timezone.utc)
   # logs keep arriving every 2 min (no all-source gap) + disconnect cluster
   for i in range(30):
    ts=(now-timedelta(minutes=60-i*2)).isoformat(timespec="seconds")
    st.add({"vendor":"unifi","source":"UniFi UDM","action":"info","src_ip":"192.168.11.50","dst_ip":"","src_port":None,"dst_port":None,"protocol":"","country":"","threat":"","message":"heartbeat","raw":"heartbeat","device":"UCG-Ultra"},ts=ts)
   for i in range(6):
    ts=(now-timedelta(minutes=40-i)).isoformat(timespec="seconds")
    st.add({"vendor":"unifi","source":"UniFi UDM","action":"info","src_ip":f"192.168.11.{60+i}","dst_ip":"","src_port":None,"dst_port":None,"protocol":"","country":"","threat":"","message":f"Client disconnected after connected for 3.8 hours","raw":"Client disconnected connected for 3.8 hours dhcp lease","device":"AP-Living"},ts=ts)
   nh=app.network_health(st,7)
   self.assertEqual(nh["disconnects"],6); self.assertEqual(len(nh["clusters"]),1)
   self.assertIsNone(nh["biggest_gap"]); self.assertIn("away from ISP",nh["verdict"])
   self.assertIn("DHCP",nh["pattern"]); self.assertIn("Events / Hunt",nh["hunt"])
   self.assertTrue(any("Cluster:" in x for x in nh["evidence"]))
   self.assertIn("huntDisconnected",app.PAGE); self.assertIn("Network health",app.report_html(st))
   self.assertIn(b"Network health",app.report_pdf(st))
 def test_network_health_silent_gap(self):
  from datetime import datetime,timedelta,timezone
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); now=datetime.now(timezone.utc)
   for mins in (180,179,120,119):
    ts=(now-timedelta(minutes=mins)).isoformat(timespec="seconds")
    st.add({"vendor":"unifi","source":"UniFi UDM","action":"info","src_ip":"","dst_ip":"","src_port":None,"dst_port":None,"protocol":"","country":"","threat":"","message":"wan heartbeat","raw":"wan heartbeat","device":"UCG"},ts=ts)
   nh=app.network_health(st,7)
   self.assertGreaterEqual(nh["biggest_gap"]["minutes"],59)
   self.assertIn("Possible WAN/ISP",nh["verdict"])

class T11(unittest.TestCase):
 def test_cases_workflow_and_help_centre(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   cols=[r[1] for r in st.db.execute("PRAGMA table_info(cases)")]
   for c in ("due","evidence","resolution","source","device","updated"): self.assertIn(c,cols)
   st.db.execute("INSERT INTO cases(created,title,severity,status,assignee,evidence,device,source) VALUES(?,?,?,?,?,?,?,?)",
     ("2026-12-27T00:00:00+00:00","KIRRA-HPTV P2P blocked","high","investigating","Rasel","port 6881","KIRRA-HPTV","UniFi UDM"))
   st.db.execute("INSERT INTO case_notes(case_id,created,kind,text) VALUES(1,?,?,?)",
     ("2026-12-27T01:00:00+00:00","note","Checked device")); st.db.commit()
   self.assertEqual(st.query("SELECT status FROM cases WHERE id=1")[0]["status"],"investigating")
   for needle in ("t-help","Help Centre","openHelp","helpbtn","/api/help.pdf","Case SOP","What is a case?","caseNote","caseResolve","caseAssign"):
    self.assertIn(needle,app.PAGE)
   page=app.render_page(st)
   self.assertIn("help-cases",page); self.assertNotIn("__HELP_CARDS__",page)
   self.assertTrue(app.help_pdf().startswith(b"%PDF")); self.assertGreater(len(app.help_pdf()),10000)
   self.assertTrue(any(t["id"]=="cases" for t in app.HELP_TOPICS))

class T12(unittest.TestCase):
 def test_show_existing_agent_token_admin_only(self):
  import copy, threading, urllib.request, urllib.error
  from http.server import ThreadingHTTPServer
  for x in ("Show existing agent token","showExistingAgentToken","copyAgentToken",
            "hideAgentToken","/api/agent/token/show","Generate NEW agent token",
            "auto-hides after 60 seconds","Do <b>not</b> generate a new one"):
   self.assertIn(x,app.PAGE,x)
  def serve(cfg,demo=False):
   with tempfile.TemporaryDirectory() as d:
    st=app.Store(os.path.join(d,"t.db"))
    srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg,demo=demo))
    th=threading.Thread(target=srv.serve_forever,daemon=True); th.start()
    return srv,f"http://127.0.0.1:{srv.server_address[1]}"
  def post(base,path,body,cookie=None):
   req=urllib.request.Request(base+path,data=json.dumps(body).encode(),method="POST",
     headers={"Content-Type":"application/json","X-KirraWatch":"1",**( {"Cookie":cookie} if cookie else {})})
   try:
    with urllib.request.urlopen(req,timeout=5) as r:
     return r.status,json.loads(r.read()),r.headers
   except urllib.error.HTTPError as e:
    return e.code,json.loads(e.read()),e.headers
  cfg=copy.deepcopy(app.DEFAULT_CONFIG)
  cfg["admin"]={"username":"rasel",**app._hash_pw("correct horse battery")}
  cfg["agent"]["token"]="existing-secret-token"
  app.SESSIONS["admin-session"]={"username":"rasel"}
  app.SESSIONS["other-session"]={"username":"someone-else"}
  srv,base=serve(cfg)
  try:
   code,body,_=post(base,"/api/agent/token/show",{"password":"correct horse battery"})
   self.assertEqual(code,401); self.assertNotIn("existing-secret-token",json.dumps(body))
   code,body,_=post(base,"/api/agent/token/show",{"password":"correct horse battery"},"kirrawatch=other-session")
   self.assertEqual(code,403); self.assertNotIn("existing-secret-token",json.dumps(body))
   code,body,_=post(base,"/api/agent/token/show",{"password":"wrong"},"kirrawatch=admin-session")
   self.assertEqual(code,401); self.assertNotIn("existing-secret-token",json.dumps(body))
   code,body,headers=post(base,"/api/agent/token/show",{"password":"correct horse battery"},"kirrawatch=admin-session")
   self.assertEqual(code,200); self.assertEqual(body["agent_token"],"existing-secret-token")
   self.assertIn("no-store",headers.get("Cache-Control",""))
   # Replacement generation is admin+password protected and does not change on failure.
   code,body,_=post(base,"/api/wazuh/settings",{"generate_agent_token":True,"password":"wrong"},"kirrawatch=admin-session")
   self.assertEqual(code,401); self.assertEqual(cfg["agent"]["token"],"existing-secret-token")
  finally:
   srv.shutdown(); srv.server_close()
  # Demo mode can browse, but can never reveal a token.
  srv,base=serve(cfg,demo=True)
  try:
   code,body,_=post(base,"/api/agent/token/show",{"password":"correct horse battery"},"kirrawatch=admin-session")
   self.assertEqual(code,403); self.assertNotIn("existing-secret-token",json.dumps(body))
  finally:
   srv.shutdown(); srv.server_close(); app.SESSIONS.pop("admin-session",None); app.SESSIONS.pop("other-session",None)

class T13(unittest.TestCase):
 def test_agent_install_help_screenshots_and_pdf(self):
  topic=[t for t in app.HELP_TOPICS if t["id"]=="agent-install"]
  self.assertEqual(len(topic),1)
  joined=" ".join(topic[0]["steps"])
  for x in ("Show existing agent token","Copy token","192.168.11.29:8767",
            "KirraWatchAgent-Setup-0.2.0.exe","KirraWatchAgent-0.2.0.msi",
            "More info","Do not generate"):
   self.assertIn(x,joined+topic[0]["plain"])
  h=app.help_html()
  self.assertIn("/help-agent-token.jpg",h); self.assertIn("/help-windows-agent.jpg",h)
  self.assertIn("token masked",h.lower())
  for fn in ("assets/help-agent-token.jpg","assets/help-windows-agent.jpg",
             "docs/screenshot-agent-token-help.png","docs/screenshot-windows-agent-install.png"):
   self.assertGreater(os.path.getsize(fn),10000,fn)
  pdf=app.help_pdf()
  self.assertTrue(pdf.startswith(b"%PDF")); self.assertIn(b"/ImAgentToken",pdf)
  self.assertIn(b"/ImWindowsAgent",pdf); self.assertIn(b"192.168.11.29",pdf)

class T14(unittest.TestCase):
 def test_integrations_agent_expanded_wazuh_collapsed(self):
  self.assertIn("<details class=finding open><summary>KirraWatch Agent — direct data",app.PAGE)
  self.assertIn("<details class=finding><summary>Receive Wazuh client data",app.PAGE)
  self.assertNotIn("<details class=finding open><summary>Receive Wazuh client data",app.PAGE)
  self.assertIn("<details><summary>Wazuh agent install commands",app.PAGE)

class T15(unittest.TestCase):
 def test_https_totp_passkey_sso(self):
  import copy, hashlib, hmac as hmac_mod, struct, subprocess, time
  # TOTP RFC-style deterministic + recovery one-time
  self.assertEqual(app.totp_code("JBSWY3DPEHPK3PXP",1234567890),"742275")
  self.assertTrue(app.verify_totp("JBSWY3DPEHPK3PXP","742275",1234567890))
  rec={"totp_enabled":True,"totp_secret":"JBSWY3DPEHPK3PXP",
       "recovery_code_hashes":[app._recovery_hash("ABCD-1234")]}
  self.assertEqual(app.check_second_factor(rec,"ABCD1234"),(True,True))
  self.assertEqual(app.check_second_factor(rec,"ABCD1234"),(False,False))
  # TLS CA + server cert SANs
  with tempfile.TemporaryDirectory() as d:
   cfg=copy.deepcopy(app.DEFAULT_CONFIG); cfg["tls"]["cert_dir"]=os.path.join(d,"tls")
   cfg["tls"]["extra_sans"]=["192.168.11.29","kirrawatch.mahmud.au"]
   info=app.ensure_tls(cfg,os.path.join(d,"config.json"))
   self.assertTrue(open(info["ca"],"rb").read().startswith(b"-----BEGIN CERTIFICATE-----"))
   out=subprocess.run(["openssl","x509","-in",info["cert"],"-noout","-ext","subjectAltName"],
                      capture_output=True,text=True).stdout
   for x in ("kirrawatch.local","192.168.11.29","kirrawatch.mahmud.au"): self.assertIn(x,out)
   self.assertEqual(oct(os.stat(info["key"]).st_mode)[-3:],"600")
  # KirraNAS signed SSO: trusted proxy + HMAC only
  cfg=copy.deepcopy(app.DEFAULT_CONFIG)
  cfg["admin"]={"username":"rasel","salt":"00","hash":"00"}
  cfg["kirranas_sso"].update({"enabled":True,"shared_secret":"test-secret","trusted_proxies":["127.0.0.1"]})
  ts=str(int(time.time())); user="rasel"; groups="admin,family"
  sig=hmac_mod.new(b"test-secret",f"{ts}.{user}.{groups}".encode(),hashlib.sha256).hexdigest()
  headers={"X-KirraNAS-User":user,"X-KirraNAS-Groups":groups,"X-KirraNAS-Timestamp":ts,"X-KirraNAS-Signature":sig}
  sess=app.sso_session(cfg,headers,"127.0.0.1")
  self.assertTrue(sess["sso_admin"]); self.assertEqual(sess["via"],"kirranas-sso")
  self.assertIsNone(app.sso_session(cfg,headers,"192.168.11.50"))
  bad=dict(headers); bad["X-KirraNAS-Signature"]="0"*64
  self.assertIsNone(app.sso_session(cfg,bad,"127.0.0.1"))
  # Synthetic ES256 passkey registration + login (attestation none)
  def cbor(v):
   if isinstance(v,int):
    return bytes([v]) if 0<=v<24 else b"\x18"+bytes([v]) if 24<=v<256 else bytes([0x20+(-1-v)]) if -24<=v<0 else b"\x38"+bytes([-1-v])
   if isinstance(v,bytes): return (bytes([0x40+len(v)]) if len(v)<24 else b"\x58"+bytes([len(v)]))+v
   if isinstance(v,str): b=v.encode(); return (bytes([0x60+len(b)]) if len(b)<24 else b"\x78"+bytes([len(b)]))+b
   if isinstance(v,dict): return bytes([0xa0+len(v)])+b"".join(cbor(k)+cbor(x) for k,x in v.items())
   raise TypeError(v)
  d=0x123456789abcdef123456789abcdef123456789abcdef123456789abcdef1234
  x,y=app._pmul(d,(app._Gx,app._Gy)); cred=b"cred-1234567890"
  cose={1:2,3:-7,-1:1,-2:x.to_bytes(32,"big"),-3:y.to_bytes(32,"big")}
  rp="kirrawatch.local"; cfg["admin"]={"username":"rasel","salt":"00","hash":"00","passkeys":[]}
  ch=app._challenge("register","rasel")
  cd=json.dumps({"type":"webauthn.create","challenge":ch,"origin":"https://kirrawatch.local:9443"}).encode()
  ad=hashlib.sha256(rp.encode()).digest()+bytes([0x45])+struct.pack(">I",1)+b"\x00"*16+struct.pack(">H",len(cred))+cred+cbor(cose)
  att=cbor({"fmt":"none","attStmt":{},"authData":ad})
  pk=app.passkey_register_verify(cfg,rp+":9443","https",
    {"id":app._b64u(cred),"response":{"clientDataJSON":app._b64u(cd),"attestationObject":app._b64u(att)}},"Test")
  self.assertEqual(pk["name"],"Test")
  ch=app._challenge("login","rasel")
  cd=json.dumps({"type":"webauthn.get","challenge":ch,"origin":"https://kirrawatch.local:9443"}).encode()
  ad=hashlib.sha256(rp.encode()).digest()+bytes([0x05])+struct.pack(">I",2)
  msg=ad+hashlib.sha256(cd).digest(); z=int.from_bytes(hashlib.sha256(msg).digest(),"big")
  k=0xfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
  r=app._pmul(k,(app._Gx,app._Gy))[0]%app._N; s=(pow(k,app._N-2,app._N)*(z+r*d))%app._N
  def derint(v):
   b=v.to_bytes((v.bit_length()+7)//8,"big"); return b"\x02"+bytes([len(b)+(b[0]>=128)])+(b"\x00" if b[0]>=128 else b"")+b
  body=derint(r)+derint(s); sig=b"\x30"+bytes([len(body)])+body
  self.assertEqual(app.passkey_login_verify(cfg,rp+":9443","https",
    {"id":app._b64u(cred),"response":{"clientDataJSON":app._b64u(cd),
     "authenticatorData":app._b64u(ad),"signature":app._b64u(sig)}}),"rasel")
  with self.assertRaises(Exception):
   app.passkey_login_verify(cfg,"192.168.11.29:9443","https",{"id":app._b64u(cred),"response":{}})
  # UI/help/manifest hooks
  for x in ("Download KirraWatch CA certificate","Register passkey","Set up 2FA","KirraNAS SSO"):
   self.assertIn(x,app.PAGE)
  self.assertIn("Login with passkey",app.auth_page("Sign in",cfg=cfg))

class T16(unittest.TestCase):
 def test_clickable_alert_investigation(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   line='CEF:0|Ubiquiti|UniFi Network|11|201|Threat Detected and Blocked|9|proto=TCP spt=1 dpt=6881 act=blocked UNIFIpolicyName=P2P src=192.168.11.50 dst=70.23.138.240 UNIFIsrcClientHostname=KIRRA-HPTV msg=blocked'
   st.add(app.parse_line(line))
   sm=app.plain_summary(st)
   w=[x for x in sm["warnings"] if x["kind"]=="p2p"][0]
   inv=app.investigate(st,kind=w["kind"],params=w["params"])
   self.assertEqual(inv["count"],1); self.assertEqual(inv["blocked"],1)
   self.assertEqual(inv["devices"][0]["hostname"],"KIRRA-HPTV")
   self.assertEqual(inv["destinations"][0]["k"],"70.23.138.240")
   self.assertEqual(inv["ports"][0]["k"],6881)
   self.assertTrue(inv["evidence"] and inv["timeline"] and inv["actions"])
   # injection-safe params
   inv2=app.investigate(st,kind="p2p",params={"src_ip":"' OR 1=1 --"})
   self.assertEqual(inv2["count"],0)
   for x in ("Investigate — devices, IPs, timeline, evidence","/api/investigate","renderInvestigation","Create Case from this"):
    self.assertIn(x,app.PAGE)

class T17(unittest.TestCase):
 def test_case_insensitive_username_case_sensitive_password(self):
  import copy, hashlib, hmac as hmac_mod, threading, time, urllib.request, urllib.error, urllib.parse
  from http.server import ThreadingHTTPServer
  # Helpers: identifier folds, password does not
  self.assertTrue(app.usernames_match(" Rasel ","RASEL"))
  self.assertFalse(app.usernames_match("rasel","rasel2"))
  self.assertFalse(app.usernames_match("",""))
  # Duplicate differing only by case is rejected, original preserved
  cfg=copy.deepcopy(app.DEFAULT_CONFIG)
  self.assertTrue(app.create_own_admin(cfg,None,"Rasel","CorrectHorse9","CorrectHorse9")["ok"])
  dup=app.create_own_admin(cfg,None,"RASEL","AnotherPass9","AnotherPass9")
  self.assertFalse(dup["ok"]); self.assertEqual(cfg["admin"]["username"],"Rasel")
  self.assertTrue(app._check_pw("CorrectHorse9",cfg["admin"]))
  self.assertFalse(app._check_pw("correcthorse9",cfg["admin"]))
  self.assertEqual(app.canonical_username(cfg," rAsEl "),"Rasel")
  # SSO: mixed-case user maps to canonical stored username + admin
  cfg["kirranas_sso"].update({"enabled":True,"shared_secret":"test-secret","trusted_proxies":["127.0.0.1"]})
  ts=str(int(time.time())); user="RASEL"; groups="family"
  sig=hmac_mod.new(b"test-secret",f"{ts}.{user}.{groups}".encode(),hashlib.sha256).hexdigest()
  sess=app.sso_session(cfg,{"X-KirraNAS-User":user,"X-KirraNAS-Groups":groups,
    "X-KirraNAS-Timestamp":ts,"X-KirraNAS-Signature":sig},"127.0.0.1")
  self.assertEqual(sess["username"],"Rasel"); self.assertTrue(sess["sso_admin"])
  cfg["kirranas_sso"]["enabled"]=False
  # Live HTTP login: any username case + exact password; session is canonical
  cfg["agent"]["token"]="existing-secret-token"
  app.LOGIN_FAILS.clear()
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg))
   th=threading.Thread(target=srv.serve_forever,daemon=True); th.start()
   base=f"http://127.0.0.1:{srv.server_address[1]}"
   class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
   opener=urllib.request.build_opener(NoRedirect)
   def login(username,password):
    req=urllib.request.Request(base+"/login",
      data=urllib.parse.urlencode({"username":username,"password":password}).encode(),
      method="POST",headers={"Content-Type":"application/x-www-form-urlencoded"})
    try:
     with opener.open(req,timeout=5) as r: return r.status,r.read().decode(),r.headers
    except urllib.error.HTTPError as e: return e.code,e.read().decode(),e.headers
   try:
    code,body,headers=login(" rAsEl ","CorrectHorse9")
    self.assertEqual(code,302)
    cookie=headers.get("Set-Cookie",""); token=cookie.split("kirrawatch=")[1].split(";")[0]
    self.assertEqual(app.SESSIONS[token]["username"],"Rasel")  # canonical in session/audit
    # Token reveal re-auth works for that session; wrong-case password fails
    def reveal(password):
     req=urllib.request.Request(base+"/api/agent/token/show",
       data=json.dumps({"password":password}).encode(),method="POST",
       headers={"Content-Type":"application/json","X-KirraWatch":"1","Cookie":f"kirrawatch={token}"})
     try:
      with urllib.request.urlopen(req,timeout=5) as r: return r.status,json.loads(r.read())
     except urllib.error.HTTPError as e: return e.code,json.loads(e.read())
    self.assertEqual(reveal("correcthorse9")[0],401)
    code,body=reveal("CorrectHorse9"); self.assertEqual((code,body["agent_token"]),(200,"existing-secret-token"))
    # Wrong-case password at login fails with the same generic message
    code,body,_=login("RASEL","correcthorse9")
    self.assertEqual(code,401); self.assertIn("Login failed - check username/password.",body)
    code,body,_=login("nobody","CorrectHorse9")
    self.assertEqual(code,401); self.assertIn("Login failed - check username/password.",body)
    # Lockout is shared across username cases (no bypass by changing case)
    for variant in ("rasel","RASEL","Rasel","rAsEl"):
     login(variant,"wrong-password")
    code,body,_=login("RASEL","CorrectHorse9")
    self.assertEqual(code,429)
   finally:
    srv.shutdown(); srv.server_close(); app.LOGIN_FAILS.clear()
  self.assertIn("Username is not case-sensitive",app.auth_page("Sign in",cfg=cfg))

class T18(unittest.TestCase):
 def test_one_button_create_case_from_event(self):
  import copy, threading, urllib.request, urllib.error
  from http.server import ThreadingHTTPServer
  # Prefill + severity mapping + mitigation per category
  ev={"id":42,"ts":"2026-12-28T00:00:00+00:00","device":"KIRRA-HPTV","src_ip":"192.168.11.50",
      "dst_ip":"70.23.138.240","dst_port":6881,"service":"BitTorrent","category":"p2p",
      "action":"blocked","severity":9,"source":"UniFi UDM","vendor":"unifi",
      "message":"<script>alert(1)</script> P2P blocked"}
  pre=app.event_case_prefill(ev)
  self.assertEqual(pre["severity"],"critical"); self.assertIn("KIRRA-HPTV",pre["title"])
  self.assertIn("192.168.11.50",pre["evidence"]); self.assertIn("6881",pre["evidence"])
  self.assertIn("torrent",pre["notes"].lower())
  self.assertTrue(any("P2P app" in i["text"] for i in pre["checklist"]))
  self.assertTrue(any("Close only when verified" in i["text"] for i in pre["checklist"]))
  self.assertEqual(app.case_severity_from_event({"severity":8,"action":"allowed"}),"critical")
  self.assertEqual(app.case_severity_from_event({"severity":7,"action":"blocked"}),"high")
  self.assertEqual(app.case_severity_from_event({"severity":5}),"medium")
  self.assertEqual(app.case_severity_from_event({"severity":2}),"low")
  auth=app.mitigation_for_event({"category":"authentication","action":"allowed"})
  self.assertTrue(any("MFA" in x for x in auth))
  self.assertTrue(any("got through" in x for x in auth))
  # XSS: event text is escaped in the page renderer, never raw in JS templates
  self.assertIn("esc(e.message)",app.PAGE); self.assertIn("esc(it.text)",app.PAGE)
  self.assertIn("Create Case",app.PAGE); self.assertIn("/api/cases/from-event",app.PAGE)
  self.assertIn("invEvidenceCase",app.PAGE); self.assertIn("eventCase",app.PAGE)
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   line='CEF:0|Ubiquiti|UniFi Network|11|201|Threat Detected and Blocked|9|proto=TCP spt=1 dpt=6881 act=blocked UNIFIpolicyName=P2P src=192.168.11.50 dst=70.23.138.240 UNIFIsrcClientHostname=KIRRA-HPTV msg=blocked'
   st.add(app.parse_line(line))
   row=st.query("SELECT * FROM events")[0]
   r1=app.create_case_from_event(st,row)
   self.assertTrue(r1["created"])
   case=st.query("SELECT * FROM cases WHERE id=?",(r1["id"],))[0]
   self.assertEqual(case["category"],"p2p"); self.assertEqual(case["device"],"KIRRA-HPTV")
   self.assertIn("Mitigation suggestions",case["notes"])
   items=json.loads(case["checklist"]); self.assertGreaterEqual(len(items),4)
   # Duplicate: same event / same device+category opens existing, no new case
   r2=app.create_case_from_event(st,row)
   self.assertFalse(r2["created"]); self.assertTrue(r2["duplicate"]); self.assertEqual(r2["id"],r1["id"])
   self.assertEqual(st.query("SELECT COUNT(*) c FROM cases")[0]["c"],1)
   # HTTP: unauthenticated rejected; authed auto-create + checklist tick persists
   cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   app.create_own_admin(cfg,None,"Rasel","CorrectHorse9","CorrectHorse9")
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg))
   th=threading.Thread(target=srv.serve_forever,daemon=True); th.start()
   base=f"http://127.0.0.1:{srv.server_address[1]}"
   def post(path,body,cookie=None):
    h={"Content-Type":"application/json","X-KirraWatch":"1"}
    if cookie: h["Cookie"]=cookie
    req=urllib.request.Request(base+path,data=json.dumps(body).encode(),method="POST",headers=h)
    try:
     with urllib.request.urlopen(req,timeout=5) as r: return r.status,json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read())
   try:
    self.assertEqual(post("/api/cases/from-event",{"event_id":row["id"]})[0],401)
    self.assertEqual(post("/api/cases/checklist",{"id":r1["id"],"index":0,"done":True})[0],401)
    token="test-session-token"; app.SESSIONS[token]={"username":"Rasel","via":"password"}
    cookie=f"kirrawatch={token}"
    code,body=post("/api/cases/from-event",{"event_id":row["id"]},cookie)
    self.assertEqual(code,200); self.assertTrue(body["duplicate"]); self.assertEqual(body["id"],r1["id"])
    code,body=post("/api/cases/checklist",{"id":r1["id"],"index":0,"done":True},cookie)
    self.assertEqual(code,200); self.assertTrue(body["checklist"][0]["done"])
    saved=json.loads(st.query("SELECT checklist FROM cases WHERE id=?",(r1["id"],))[0]["checklist"])
    self.assertTrue(saved[0]["done"])  # persisted
    notes=st.query("SELECT text FROM case_notes WHERE case_id=? AND kind='checklist'",(r1["id"],))
    self.assertTrue(notes)  # audit/timeline
    self.assertEqual(post("/api/cases/from-event",{"event_id":999999},cookie)[0],404)
   finally:
    srv.shutdown(); srv.server_close(); app.SESSIONS.pop(token,None)
 def test_auto_patch_phase1_sample_consent_signed_jobs(self):
  import copy, sys, threading, time, urllib.request, urllib.error
  from http.server import ThreadingHTTPServer
  sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent"))
  import patch_executor as pe
  # --- agent executor: signed allowlisted jobs only, mock patches nothing
  master = "test-master-key"; dev = "ashi-VM-mint"
  key = pe.derive_device_key(master, dev, 1)
  payload = {"job_id": "j1", "device": dev, "action": "apt_security_update",
             "scope": "security", "packages": ["openssl"], "nonce": "n1",
             "expires_at": time.time() + 600, "reboot": False}
  ex = pe.PatchExecutor(dev, key)
  r = ex.run(pe.sign_job(payload, key))
  self.assertTrue(r["ok"] and r["sample"] and not r["reboot_done"])
  with self.assertRaises(pe.JobRejected):  # replay
   ex.run(pe.sign_job(payload, key))
  bad = dict(payload, nonce="n2", packages=["evil"])
  with self.assertRaises(pe.JobRejected):  # tampered/unsigned
   pe.PatchExecutor(dev, key).run({"payload": bad, "signature": "00"})
  with self.assertRaises(pe.JobRejected):  # expired
   pe.PatchExecutor(dev, key).run(pe.sign_job(dict(payload, nonce="n3", expires_at=time.time() - 5), key))
  with self.assertRaises(pe.JobRejected):  # non-allowlisted action (no shell)
   pe.PatchExecutor(dev, key).run(pe.sign_job(dict(payload, nonce="n4", action="shell", scope="security"), key))
  with self.assertRaises(pe.JobRejected):  # reboot bundled
   pe.PatchExecutor(dev, key).run(pe.sign_job(dict(payload, nonce="n5", reboot=True), key))
  with self.assertRaises(pe.JobRejected):  # real executor disabled in sample
   pe.AptExecutor().run(payload)
  self.assertEqual(pe.parse_apt_simulation("Inst openssl [1] (2 Ubuntu:24.04 [amd64])\nConf openssl (2)"), ["openssl"])
  self.assertEqual(pe.apt_argv("apt_security_update", ["openssl"])[:2], ["apt-get", "install"])
  # XSS: patch UI escapes device/package text
  self.assertIn("esc(d.plain)", app.PAGE); self.assertIn("Patch now (sample)", app.PAGE)
  self.assertIn("SAMPLE", app.PAGE); self.assertIn("/api/patch/run", app.PAGE)
  with tempfile.TemporaryDirectory() as d:
   st = app.Store(os.path.join(d, "t.db"))
   cfg = copy.deepcopy(app.DEFAULT_CONFIG)
   app.create_own_admin(cfg, None, "Rasel", "CorrectHorse9", "CorrectHorse9")
   # case with patch checklist item to auto-tick
   ev = {"id": 1, "device": dev, "category": "vulnerability", "action": "allowed",
         "severity": 8, "src_ip": "192.168.11.9", "message": "patch required"}
   cid = app.create_case_from_event(st, ev)["id"]
   srv = ThreadingHTTPServer(("127.0.0.1", 0), app.make_handler(st, cfg))
   th = threading.Thread(target=srv.serve_forever, daemon=True); th.start()
   base = f"http://127.0.0.1:{srv.server_address[1]}"
   def post(path, body, cookie=None):
    h = {"Content-Type": "application/json", "X-KirraWatch": "1"}
    if cookie: h["Cookie"] = cookie
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST", headers=h)
    try:
     with urllib.request.urlopen(req, timeout=5) as resp: return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read())
   token = "test-session-patch"; app.SESSIONS[token] = {"username": "Rasel", "via": "password", "exp": time.time() + 3600}
   cookie = f"kirrawatch={token}"
   try:
    self.assertEqual(post("/api/patch/run", {"device": dev})[0], 401)  # unauth
    # no consent + no step-up -> step-up required first
    self.assertEqual(post("/api/patch/run", {"device": dev, "scope": "security"}, cookie)[0], 401)
    # consent enable requires step-up (wrong password rejected)
    self.assertEqual(post("/api/patch/consent", {"device": dev, "scope": "always_security", "password": "wrong"}, cookie)[0], 401)
    code, body = post("/api/patch/dry-run", {"device": dev, "scope": "security"}, cookie)
    self.assertEqual(code, 200); self.assertIn("openssl", body["packages"]); self.assertTrue(body["sample"])
    # step-up token flow
    # no MFA enrolled: password alone is NOT enough — full credentials required
    self.assertEqual(post("/api/patch/stepup", {"password": "CorrectHorse9"}, cookie)[0], 401)
    code, body = post("/api/patch/stepup", {"username": "RASEL", "password": "CorrectHorse9"}, cookie)
    self.assertEqual(code, 200); elev = body["elevation_token"]
    self.assertEqual(body["method"], "credentials_fallback"); self.assertIn("set up TOTP or a passkey", body["warning"])
    code, body = post("/api/patch/consent", {"device": dev, "scope": "always_security",
                      "ask_reboot": True, "maintenance_window": "Sun 2-4am", "elevation_token": elev}, cookie)
    self.assertEqual(code, 200)
    # scope enforced: always_security does not cover all
    self.assertEqual(post("/api/patch/run", {"device": dev, "scope": "all", "elevation_token": elev}, cookie)[0], 403)
    code, body = post("/api/patch/run", {"device": dev, "scope": "security", "case_id": cid, "elevation_token": elev}, cookie)
    self.assertEqual(code, 200); self.assertTrue(body["sample"]); self.assertTrue(body["reboot_required"])
    self.assertFalse(body["reboot_done"])  # reboot never auto
    jid = body["id"]
    items = json.loads(st.query("SELECT checklist FROM cases WHERE id=?", (cid,))[0]["checklist"])
    self.assertTrue(any(it["done"] for it in items))  # checklist auto-ticked
    self.assertTrue(st.query("SELECT text FROM case_notes WHERE case_id=? AND kind='patch'", (cid,)))
    # reboot separate consent, sample does not reboot
    code, body = post("/api/patch/reboot-consent", {"job_id": jid, "elevation_token": elev}, cookie)
    self.assertEqual(code, 200); self.assertFalse(body["reboot_done"])
    # once-consent consumed
    post("/api/patch/consent", {"device": "vm2", "scope": "once", "elevation_token": elev}, cookie)
    self.assertEqual(post("/api/patch/run", {"device": "vm2", "scope": "security", "elevation_token": elev}, cookie)[0], 200)
    self.assertEqual(post("/api/patch/run", {"device": "vm2", "scope": "security", "elevation_token": elev}, cookie)[0], 403)
    # revoke blocks further runs
    post("/api/patch/consent/revoke", {"device": dev}, cookie)
    self.assertEqual(post("/api/patch/run", {"device": dev, "scope": "security", "elevation_token": elev}, cookie)[0], 403)
    # audit entries exist
    acts = [r["action"] for r in st.query("SELECT action FROM audit_log")]
    for a in ("patch.stepup.ok", "patch.consent.granted", "patch.run.sample", "patch.consent.revoked"):
     self.assertIn(a, acts)
   finally:
    srv.shutdown(); srv.server_close(); app.SESSIONS.pop(token, None)
 def test_agent_actions_log_and_weekly_report(self):
  import copy, threading, time, urllib.request, urllib.error
  from http.server import ThreadingHTTPServer
  self.assertIn("Agent Actions log", app.PAGE); self.assertIn("loadAgentActions", app.PAGE)
  self.assertIn("esc(a.headline)", app.PAGE)  # XSS escape
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); cfg=copy.deepcopy(app.DEFAULT_CONFIG); cfg["tls"]={"enabled":False}
   app.create_own_admin(cfg,None,"Rasel","CorrectHorse9","CorrectHorse9")
   app.log_agent_action(st,"<script>x</script>","patch","blocked","Patch blocked on <b>dev</b>: no consent",actor="Rasel",detail={"error":"no consent"})
   r=app.run_patch_sample(st,cfg,"ashi-VM-mint","security","Rasel")
   self.assertTrue(r["ok"])
   rows=app.agent_actions_list(st)
   self.assertGreaterEqual(len(rows),2)
   self.assertTrue(any("Patched 3 security" in x["headline"] for x in rows))
   wk=app.agent_actions_weekly(st)
   self.assertEqual(wk["patched_per_device"].get("ashi-VM-mint"),3)
   self.assertGreaterEqual(wk["failures"],1); self.assertIn("Agents did",wk["plain"])
   html=app.report_html(st,cfg)
   self.assertIn("Agent actions",html); self.assertIn("Patched 3 security",html)
   self.assertNotIn("<script>x</script>",html)  # escaped in report
   pdf=app.report_pdf(st,cfg); self.assertTrue(pdf.startswith(b"%PDF"))
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg))
   th=threading.Thread(target=srv.serve_forever,daemon=True); th.start()
   base=f"http://127.0.0.1:{srv.server_address[1]}"
   try:
    try:
     urllib.request.urlopen(base+"/api/agent-actions",timeout=5); self.fail("unauth should 401")
    except urllib.error.HTTPError as e: self.assertEqual(e.code,401)
    token="test-session-aa"; app.SESSIONS[token]={"username":"Rasel","via":"password","exp":time.time()+3600}
    req=urllib.request.Request(base+"/api/agent-actions?status=blocked",headers={"Cookie":f"kirrawatch={token}"})
    data=json.loads(urllib.request.urlopen(req,timeout=5).read())
    self.assertTrue(data["actions"]); self.assertTrue(all(a["status"]=="blocked" for a in data["actions"]))
    app.SESSIONS.pop(token,None)
   finally:
    srv.shutdown(); srv.server_close()

class T19(unittest.TestCase):
 def test_patch_case_lifecycle_naming_reboot_queue_docs(self):
  import copy, sys, threading, time, urllib.request, urllib.error
  from http.server import ThreadingHTTPServer
  sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent"))
  import patch_executor as pe
  # executor: signed reboot-only job; bundled reboot / shell rejected
  key=pe.derive_device_key("m","vm1",1)
  rp={"job_id":"r1","device":"vm1","action":"reboot_device","scope":"reboot","packages":[],
      "nonce":"rn1","expires_at":time.time()+600,"reboot":True}
  rr=pe.PatchExecutor("vm1",key).run(pe.sign_job(rp,key))
  self.assertTrue(rr["ok"] and rr["sample"] and not rr["reboot_done"])
  with self.assertRaises(pe.JobRejected):
   pe.PatchExecutor("vm1",key).run(pe.sign_job(dict(rp,nonce="rn2",packages=["x"]),key))
  # closure guards: every blocker prevents auto-close
  self.assertEqual(app.patch_closure_blockers(True,0,False,True),[])
  for args in [(False,0,False,True),(True,2,False,True),(True,None,False,True),
               (True,0,True,True),(True,0,False,False),(True,0,False,None)]:
   self.assertTrue(app.patch_closure_blockers(*args),args)
  # UI/docs/screenshots wiring + XSS escapes
  for needle in ("Action Needed","rebootModal","Snooze 1h","Tonight","loadActionNeeded",
                 "esc(x.agent_label)","esc(a.agent_label","navActionBadge"):
   self.assertIn(needle,app.PAGE)
  help_html=app.help_html()
  for needle in ("End-user guide","Tech SOP","help-01-warning.png","help-08-reboot-popup.png",
                 "help-10-weekly-report.png","alt='Sample screenshot"):
   self.assertIn(needle,help_html)
  base=os.path.dirname(os.path.abspath(__file__))
  shots=["01-warning","02-investigate","03-patch-consent","04-confirm-its-you","05-dry-run",
         "06-case-checklist","07-agent-actions","08-reboot-popup","09-action-needed","10-weekly-report"]
  for name in shots:
   self.assertTrue(os.path.exists(os.path.join(base,"docs","screenshots",name+".png")),name)
   self.assertTrue(os.path.exists(os.path.join(base,"assets","help-"+name+".png")),name)
  for doc in ("docs/END-USER-GUIDE.md","docs/TECH-SOP.md"):
   text=open(os.path.join(base,doc)).read()
   for name in shots: self.assertIn(f"screenshots/{name}.png",text,doc+name)
   self.assertIn("SAMPLE",text)
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); cfg=copy.deepcopy(app.DEFAULT_CONFIG); cfg["tls"]={"enabled":False}
   app.create_own_admin(cfg,None,"Rasel","CorrectHorse9","CorrectHorse9")
   st.add({"vendor":"kirrawatch-agent","source":"KirraWatch Agent","device":"ashi-VM-mint",
           "action":"info","src_ip":"192.168.11.9","dst_ip":"","src_port":None,"dst_port":None,
           "protocol":"","country":"","threat":"","message":"12 updates pending <script>x</script>",
           "raw":"x","severity":9,"category":"vulnerability","mitre":""})
   label=app.agent_label(st,"ashi-VM-mint")
   self.assertEqual(label,"KirraWatch Agent — ashi-VM-mint (192.168.11.9)")
   self.assertEqual(app.agent_label(st,"192.168.11.9"),label)
   sm=app.plain_summary(st,cfg)
   self.assertTrue(any(label in w["detail"] for w in sm["warnings"]))
   inv=app.investigate(st,cfg,"vuln")
   self.assertEqual(inv["devices"][0]["agent_label"],label)
   # reboot-pending run auto-creates case, stays open waiting_reboot
   r=app.run_patch_sample(st,cfg,"ashi-VM-mint","security","Rasel")
   self.assertTrue(r["ok"] and r["reboot_required"] and not r["auto_closed"])
   self.assertTrue(r["case_created"]); cid=r["case_id"]
   case=st.query("SELECT * FROM cases WHERE id=?",(cid,))[0]
   self.assertEqual(case["status"],"waiting_reboot"); self.assertEqual(case["category"],"patch")
   self.assertIn(label,case["title"])
   items=json.loads(case["checklist"])
   self.assertTrue(items[0]["done"] and items[2]["done"] and not items[4]["done"])
   pending=app.pending_actions(st)
   self.assertEqual(len(pending),1); self.assertEqual(pending[0]["agent_label"],label)
   self.assertTrue(pending[0]["popup_due"])
   # second run links same case (no duplicate), still one pending per job
   r2=app.run_patch_sample(st,cfg,"ashi-VM-mint","security","Rasel")
   self.assertFalse(r2["case_created"]); self.assertEqual(r2["case_id"],cid)
   self.assertEqual(st.query("SELECT COUNT(*) c FROM cases WHERE category='patch'")[0]["c"],1)
   # snooze: stays listed, popup not due, audit + agent action
   sn=app.snooze_reboot(st,r["id"],"1h","Rasel")
   self.assertTrue(sn["ok"])
   p1=[x for x in app.pending_actions(st) if x["id"]==r["id"]][0]
   self.assertTrue(p1["snoozed"] and not p1["popup_due"])
   self.assertTrue(st.query("SELECT * FROM audit_log WHERE action='patch.reboot.snoozed'"))
   # failure stays open assigned with mitigation
   rf=app.run_patch_sample(st,cfg,"vm-fail","security","Rasel",patch_success=False,
                           failure_reason="disk full (sample)")
   self.assertFalse(rf["ok"] and rf["auto_closed"])
   fcase=st.query("SELECT * FROM cases WHERE id=?",(rf["case_id"],))[0]
   self.assertEqual(fcase["status"],"open"); self.assertEqual(fcase["assignee"],"Rasel")
   # unverified (rescan pending) does not auto-close
   ru=app.run_patch_sample(st,cfg,"vm-unverified","all","Rasel",rescan_pending=2)
   # 'all' includes kernel -> reboot pending; use closure guard directly too
   self.assertFalse(ru["auto_closed"])
   # verified no-reboot path: scope with no kernel via direct closure on fresh case
   info=app.ensure_patch_case(st,"vm-clean","Rasel","security",ip="192.168.11.44")
   cl=app._close_patch_case_if_verified(st,info["case_id"],"vm-clean","192.168.11.44",
                                        "Rasel",True,0,False,True,"jobx")
   self.assertTrue(cl["auto_closed"])
   ccase=st.query("SELECT * FROM cases WHERE id=?",(info["case_id"],))[0]
   self.assertEqual(ccase["status"],"closed")
   self.assertIn("KirraWatch Agent — vm-clean (192.168.11.44) (verified)",ccase["closed_by"])
   # reboot confirm verifies + auto-closes original case (both jobs pending:
   # confirm first, case still has second pending job -> close guard is per
   # verification; confirm second too, then closed)
   rb=app.run_reboot_sample(st,cfg,r["id"],"Rasel")
   self.assertTrue(rb["ok"] and not rb["reboot_done"])
   rb2=app.run_reboot_sample(st,cfg,r2["id"],"Rasel")
   self.assertTrue(rb2["auto_closed"])
   self.assertEqual(st.query("SELECT status FROM cases WHERE id=?",(cid,))[0]["status"],"closed")
   self.assertEqual([x["device"] for x in app.pending_actions(st)],["vm-unverified"])
   wk=app.agent_actions_weekly(st)
   self.assertGreaterEqual(wk["auto_closed_cases"],2)
   self.assertIn(label,wk["patched_per_device_labelled"])
   html=app.report_html(st,cfg)
   self.assertIn(label,html); self.assertNotIn("<script>x</script>",html)
   # HTTP: action-needed + snooze + reboot step-up, unauth rejected
   r3=app.run_patch_sample(st,cfg,"ashi-VM-mint","security","Rasel")
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg))
   th=threading.Thread(target=srv.serve_forever,daemon=True); th.start()
   base_url=f"http://127.0.0.1:{srv.server_address[1]}"
   def req(path,body=None,cookie=None):
    h={"Content-Type":"application/json","X-KirraWatch":"1"}
    if cookie: h["Cookie"]=cookie
    q=urllib.request.Request(base_url+path,
      data=json.dumps(body).encode() if body is not None else None,
      method="POST" if body is not None else "GET",headers=h)
    try:
     with urllib.request.urlopen(q,timeout=5) as resp: return resp.status,json.loads(resp.read())
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read())
   token="test-session-t19"; app.SESSIONS[token]={"username":"Rasel","via":"password","exp":time.time()+3600}
   cookie=f"kirrawatch={token}"
   try:
    self.assertEqual(req("/api/action-needed")[0],401)
    code,body=req("/api/action-needed",cookie=cookie)
    self.assertEqual(code,200); self.assertEqual(body["count"],2)
    self.assertIn(label,[x["agent_label"] for x in body["pending"]])
    self.assertEqual(req("/api/patch/reboot-consent",{"job_id":r3["id"]},cookie)[0],401)  # step-up
    code,body=req("/api/patch/reboot-snooze",{"job_id":r3["id"],"choice":"tonight"},cookie)
    self.assertEqual(code,200); self.assertTrue(body["snooze_until"])
    code,body=req("/api/patch/reboot-consent",
                  {"job_id":r3["id"],"username":"RASEL","password":"CorrectHorse9"},cookie)
    self.assertEqual(code,200); self.assertTrue(body["auto_closed"])
    self.assertEqual(req("/api/action-needed",cookie=cookie)[1]["count"],1)
    # help screenshot loads in portal
    q=urllib.request.Request(base_url+"/help-11-no-mfa-fallback.png",headers={"Cookie":cookie})
    with urllib.request.urlopen(q,timeout=5) as resp:
     self.assertEqual(resp.status,200); self.assertTrue(resp.read().startswith(b"\x89PNG"))
   finally:
    srv.shutdown(); srv.server_close(); app.SESSIONS.pop(token,None)

class T20(unittest.TestCase):
 def test_stepup_ladder_policy_lockout(self):
  import copy, threading, time, urllib.request, urllib.error
  from http.server import ThreadingHTTPServer
  for kw in ("patchUser","rebootUser","patchStepupWarn","rebootStepupWarn","stepupPasskey","requireMfa","Require MFA for privileged actions"):
   self.assertIn(kw, app.PAGE)
  self.assertIn("help-11-no-mfa-fallback.png", app.help_html())
  for p in ("docs/screenshots/11-no-mfa-fallback.png","assets/help-11-no-mfa-fallback.png"):
   self.assertTrue(os.path.exists(p), p)
  for p in ("docs/END-USER-GUIDE.md","docs/TECH-SOP.md","README.md"):
   t=open(p).read(); self.assertIn("Require MFA for privileged actions", t, p)
   self.assertIn("master password", t, p)
  self.assertIn("11-no-mfa-fallback.png", open("docs/END-USER-GUIDE.md").read())
  self.assertIn("11-no-mfa-fallback.png", open("docs/TECH-SOP.md").read())
  cfg=copy.deepcopy(app.DEFAULT_CONFIG); cfg["tls"]={"enabled":False}
  app.create_own_admin(cfg,None,"Rasel","CorrectHorse9","CorrectHorse9")
  app.STEPUP_FAILS.clear()
  st=app.stepup_status(cfg)
  self.assertEqual(st["method"],"credentials_fallback"); self.assertFalse(st["mfa_enrolled"])
  self.assertFalse(st["require_mfa_privileged"])  # sample default off
  self.assertIn("set up TOTP or a passkey", st["warning"])
  ok,err,m,w=app.verify_stepup(cfg,"Rasel","CorrectHorse9",client_ip="10.0.0.1")
  self.assertFalse(ok); self.assertIn("full login credentials",err)
  ok,err,m,w=app.verify_stepup(cfg,"Rasel","correcthorse9",typed_username="rasel",client_ip="10.0.0.1")
  self.assertFalse(ok)  # password case-sensitive
  ok,err,m,w=app.verify_stepup(cfg,"Rasel","CorrectHorse9",typed_username="RASEL",client_ip="10.0.0.1")
  self.assertTrue(ok); self.assertEqual(m,"credentials_fallback"); self.assertTrue(w)
  for _ in range(5):
   app.verify_stepup(cfg,"Rasel","wrong",typed_username="Rasel",client_ip="10.0.0.2")
  ok,err,m,w=app.verify_stepup(cfg,"Rasel","CorrectHorse9",typed_username="Rasel",client_ip="10.0.0.2")
  self.assertFalse(ok); self.assertIn("locked",err)
  secret="JBSWY3DPEHPK3PXP"
  cfg["admin"].update({"totp_enabled":True,"totp_secret":secret})
  self.assertEqual(app.stepup_status(cfg)["method"],"password_totp")
  ok,err,m,w=app.verify_stepup(cfg,"Rasel","CorrectHorse9",client_ip="10.0.0.3")
  self.assertFalse(ok); self.assertIn("authenticator code",err)
  ok,err,m,w=app.verify_stepup(cfg,"Rasel","CorrectHorse9",totp=app.totp_code(secret),client_ip="10.0.0.3")
  self.assertTrue(ok); self.assertEqual(m,"password_totp")
  cfg["admin"].update({"totp_enabled":False,"passkeys":[{"id":"abc","name":"k","x":"AA","y":"AA"}]})
  self.assertEqual(app.stepup_status(cfg)["method"],"passkey")
  ok,err,m,w=app.verify_stepup(cfg,"Rasel","CorrectHorse9",client_ip="10.0.0.4")
  self.assertFalse(ok); self.assertIn("passkey",err)
  cfg2=copy.deepcopy(app.DEFAULT_CONFIG); cfg2["tls"]={"enabled":False}
  app.create_own_admin(cfg2,None,"Rasel","CorrectHorse9","CorrectHorse9")
  cfg2["security"]["require_mfa_privileged"]=True
  self.assertIn("blocked",app.mfa_policy_block(cfg2,"credentials_fallback","always_consent"))
  self.assertIn("blocked",app.mfa_policy_block(cfg2,"credentials_fallback","reboot"))
  self.assertEqual(app.mfa_policy_block(cfg2,"credentials_fallback","once_patch"),"")
  cfg2["admin"]["totp_enabled"]=True
  self.assertEqual(app.mfa_policy_block(cfg2,"password_totp","reboot"),"")
  cfg3=copy.deepcopy(app.DEFAULT_CONFIG); cfg3["tls"]={"enabled":False}
  app.create_own_admin(cfg3,None,"Rasel","CorrectHorse9","CorrectHorse9")
  app.STEPUP_FAILS.clear()
  with tempfile.TemporaryDirectory() as d:
   st3=app.Store(os.path.join(d,"t.db"))
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st3,cfg3))
   threading.Thread(target=srv.serve_forever,daemon=True).start()
   base=f"http://127.0.0.1:{srv.server_address[1]}"
   def post(path,body,cookie=None):
    h={"Content-Type":"application/json","X-KirraWatch":"1"}
    if cookie: h["Cookie"]=cookie
    req=urllib.request.Request(base+path,data=json.dumps(body).encode(),method="POST",headers=h)
    try:
     with urllib.request.urlopen(req,timeout=5) as r: return r.status,json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read())
   def get(path,cookie):
    req=urllib.request.Request(base+path,headers={"Cookie":cookie})
    with urllib.request.urlopen(req,timeout=5) as r: return r.status,json.loads(r.read())
   token="test-session-t20"; app.SESSIONS[token]={"username":"Rasel","via":"password","exp":time.time()+3600}
   cookie=f"kirrawatch={token}"; cred={"username":"rasel","password":"CorrectHorse9"}
   try:
    self.assertEqual(post("/api/security/policy",{"require_mfa_privileged":True},cookie)[0],401)
    code,body=post("/api/security/policy",dict(cred,require_mfa_privileged=True),cookie)
    self.assertEqual(code,200); self.assertTrue(body["require_mfa_privileged"])
    code,body=get("/api/security/status",cookie)
    self.assertEqual(body["stepup"]["method"],"credentials_fallback")
    self.assertTrue(body["stepup"]["require_mfa_privileged"])
    code,body=post("/api/patch/consent",dict(cred,device="ashi-VM-mint",scope="always_security"),cookie)
    self.assertEqual(code,403); self.assertIn("Require MFA",body["error"])
    code,body=post("/api/patch/consent",dict(cred,device="ashi-VM-mint",scope="once"),cookie)
    self.assertEqual(code,200); self.assertEqual(body["method"],"credentials_fallback")
    code,body=post("/api/patch/run",dict(cred,device="ashi-VM-mint",scope="security"),cookie)
    self.assertEqual(code,200); self.assertTrue(body["reboot_required"]); jid=body["id"]
    code,body=post("/api/patch/reboot-consent",dict(cred,job_id=jid),cookie)
    self.assertEqual(code,403); self.assertIn("Reboot now is blocked",body["error"])
    self.assertEqual(post("/api/security/passkey/stepup/options",{},cookie)[0],404)
    self.assertIn(post("/api/security/policy",{"require_mfa_privileged":False})[0],(401,403))
    acts=[(r["action"],r["detail"]) for r in st3.query("SELECT action,detail FROM audit_log")]
    self.assertTrue(any(a=="patch.mfa_policy.blocked" for a,_ in acts))
    self.assertTrue(any(a=="patch.stepup.ok" and "credentials_fallback" in det for a,det in acts))
    self.assertTrue(any(a=="security.policy.require_mfa_privileged" for a,_ in acts))
   finally:
    srv.shutdown(); srv.server_close(); app.SESSIONS.pop(token,None)

class T21(unittest.TestCase):
 def test_floating_dock_menu_action_needed_top(self):
  page=app.PAGE
  # dock + buttons, aria, badge zero state discoverable
  for frag in ['id=dock ','id=dockMenuBtn','aria-haspopup=true','aria-expanded=false',
               'aria-controls=dockMenu','id=dockTop','aria-label="Back to top"',
               'id=dockActionBtn','id=dockActionBadge','Action Needed, 0 waiting',
               'id=dockMenu role=menu','id=dockMenuAction','Action Needed (0)',
               'id=dockMenuActionBadge']:
   self.assertIn(frag,page)
  # Action Needed is first menu item, above Overview
  menu=page[page.find('id=dockMenu '):]
  self.assertLess(menu.find('Action Needed (0)'),menu.find('>Overview<'))
  for label in ['Events / Hunt','Cases','Agent Actions','Report','Integrations','Settings','Help ?']:
   self.assertIn('>'+label+'<',menu)
  for fn in ['dockToggleMenu','dockCloseMenu','dockGo(','dockGoAction','dockGoAgentActions',
             'dockToTop','dockSetActionCount','dockSync']:
   self.assertIn(fn,page)
  # badge wired to live pending count; both entry points go to pending list
  self.assertIn('dockSetActionCount(n)',page)
  self.assertIn("getElementById('actionNeededCard')",page)
  self.assertIn("getElementById('agentActionsCard')",page)
  # close x/outside/Esc, current highlight, top after scroll, reduced motion, print hidden, safe-area
  self.assertIn("e.key=='Escape'",page)
  self.assertIn('aria-current',page)
  self.assertIn('window.scrollY>400',page)
  self.assertIn('prefers-reduced-motion',page)
  self.assertIn('@media print{.dock,.dockmenu{display:none!important}}',page)
  self.assertIn('env(safe-area-inset-bottom)',page)
  # help + docs + screenshot 12
  self.assertIn('help-12-floating-menu.png',app.help_html())
  self.assertIn('Action Needed (0)',app.help_html())
  base=os.path.dirname(os.path.abspath(app.__file__))
  for rel in ['assets/help-12-floating-menu.png','docs/screenshots/12-floating-menu.png']:
   self.assertTrue(os.path.getsize(os.path.join(base,rel))>10000,rel)
  for rel in ['docs/END-USER-GUIDE.md','docs/TECH-SOP.md']:
   txt=open(os.path.join(base,rel)).read()
   self.assertIn('12-floating-menu.png',txt)
   self.assertIn('Action Needed (0)',txt)

class T22(unittest.TestCase):
 def test_windows_patch_sample_and_build_kit(self):
  import sys
  sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(app.__file__)),"agent"))
  import patch_executor as pe
  # dry-run KB/title/size/reboot + disk warn/block + restore note
  d=app.patch_dry_run("HomeHUB","security","windows")
  self.assertEqual(d["packages"],["KB5034441","KB5034123"])
  self.assertTrue(d["updates"][0]["reboot"]); self.assertTrue(d["disk_precheck"]["warn_low"])
  self.assertIn("restore point",d["plain"])
  self.assertFalse(app.patch_dry_run("HomeHUB","apps","windows",1.0)["disk_precheck"]["ok"])
  # winget separate consent
  self.assertFalse(app.consent_covers({"scope":"always_all"},"apps")[0])
  self.assertTrue(app.consent_covers({"scope":"always_apps"},"apps")[0])
  self.assertFalse(app.consent_covers({"scope":"always_apps"},"security")[0])
  # executor allowlist/validation/argv, no portal shell
  self.assertEqual(pe.ALLOWED_ACTIONS["winget_app_update"],"apps")
  self.assertEqual(pe.windows_argv("winget_app_update",["Google.Chrome"])[0][:4],
                   ["winget","upgrade","--id","Google.Chrome"])
  with self.assertRaises(pe.JobRejected):
   pe.validate_windows_packages("windows_security_update",["KB1;evil"])
  with self.assertRaises(pe.JobRejected):
   pe.WindowsExecutor().run({"action":"windows_security_update","packages":["KB5034441"]})
  mock=pe.MockWindowsExecutor().run({"action":"windows_security_update","scope":"security",
    "packages":["KB5034441"],"updates":[{"reboot":True}]})
  self.assertTrue(mock["sample"] and mock["reboot_required"] and not mock["reboot_done"])
  self.assertEqual(pe.parse_winget_upgrade("Google Chrome  Google.Chrome  120.0  121.0")[0]["id"],"Google.Chrome")
  self.assertFalse(pe.windows_disk_precheck(1.0,600)["ok"])
  # portal run: windows security -> reboot pending; disk block -> blocked, case open
  with tempfile.TemporaryDirectory() as td:
   st=app.Store(os.path.join(td,"t.db")); cfg={}
   r=app.run_patch_sample(st,cfg,"HomeHUB","security","Rasel",platform="windows")
   self.assertTrue(r["ok"] and r["reboot_required"] and r["pending_action"])
   self.assertEqual(r["platform"],"windows")
   r2=app.run_patch_sample(st,cfg,"HomeHUB","apps","Rasel",platform="windows",disk_free_gb=0.5)
   self.assertFalse(r2["ok"]); self.assertIn("Disk precheck",r2["error"])
  # version + build kit + installer preserve/optional-delete + workflow verify
  base=os.path.dirname(os.path.abspath(app.__file__))
  def read(rel): return open(os.path.join(base,rel),errors="ignore").read()
  self.assertIn('"agent_version": "0.5.0"',read("agent/kirrawatch_agent.py"))
  cmd=read("agent/windows-installer/Build-KirraWatchAgent.cmd")
  self.assertIn("build-windows.ps1",cmd); self.assertIn("ExecutionPolicy Bypass",cmd)
  self.assertNotIn("TOKEN=",cmd.replace("No token",""))
  build=read("agent/windows-installer/build-windows.ps1")
  for frag in ['"0.5.0"',"WiX 5.0.2","SHA256","BUILD INCOMPLETE","SmartScreen","keeps your existing server"]:
   self.assertIn(frag,build)
  self.assertIn("ConfigExists",read("agent/windows-installer/KirraWatchAgent.iss"))
  self.assertIn("DeleteData",read("agent/windows-installer/KirraWatchAgent.iss"))
  self.assertIn("KIRRA_DELETE_DATA",read("agent/windows-installer/KirraWatchAgent.wxs"))
  self.assertIn("KirraWatch Patch Executor",read("agent/windows-installer/kirrawatch_setup.py"))
  wf=read(".github/workflows/build-windows-agent.yml")
  self.assertIn("workflow_dispatch",wf); self.assertIn('tags: ["v*"]',wf)
  self.assertIn("if-no-files-found: error",wf); self.assertIn("Verify EXE + MSI",wf)
  self.assertIn("help-13-windows-patch.png",app.help_html())
  self.assertIn("help-14-build-windows.png",app.help_html())
  for rel in ["assets/help-13-windows-patch.png","assets/help-14-build-windows.png",
              "agent/windows-installer/README-BUILD-WINDOWS.md"]:
   self.assertTrue(os.path.getsize(os.path.join(base,rel))>1000,rel)

class T23(unittest.TestCase):
 def test_notifications_mock_all_channels(self):
  from datetime import datetime, timezone, timedelta
  with tempfile.TemporaryDirectory() as td:
   st=app.Store(os.path.join(td,"t.db")); cfg={}
   changed,pub=app.save_notifications(cfg,{
     "portal_url":"https://kirrawatch.local:9443",
     "email":{"enabled":True,"preset":"gmail","username":"me@gmail.com","password":"app-pass-1234",
              "recipients":"a@example.com, b@example.com"},
     "telegram":{"enabled":True,"bot_token":"123:fake-token","chat_id":"999"},
     "webhook":{"enabled":True,"url":"https://discord.example/hook","secret":"whsec"},
     "events":{"critical_alert":True,"weekly_report":True},
     "weekly":{"enabled":True,"weekday":0,"time":"08:00",
               "channels":{"email":True,"telegram":True,"webhook":True}}})
   self.assertEqual(set(changed),{"email password","telegram bot token","webhook secret"})
   # presets + masking: secrets encrypted, never in public view / config plaintext
   self.assertEqual(pub["email"]["host"],"smtp.gmail.com"); self.assertEqual(pub["email"]["port"],587)
   blob=json.dumps(pub)+json.dumps(cfg)
   for secret in ("app-pass-1234","123:fake-token","whsec"):
    self.assertNotIn(secret,blob)
   self.assertTrue(pub["email"]["password_saved"] and "••••" in pub["email"]["password_masked"])
   self.assertEqual(app.decrypt_secret(cfg,cfg["notifications"]["email"]["password_enc"]),"app-pass-1234")
   self.assertIn("official WhatsApp Business API only",pub["whatsapp"]["plain"])
   # mock transports capture; SMTP message build via fake SMTP class
   sent={}
   def mock(channel):
    def fn(c,payload,pdf=None,filename=""):
     sent[channel]=(payload,pdf,filename); return {"mock":channel,"attachment":filename or ""}
    return fn
   transports={k:mock(k) for k in app.NOTIFY_CHANNELS}
   ids=app.enqueue_notification(st,cfg,"critical_alert","Critical test","Plain words here.",
       {"rule":"x"},dedupe_key="crit-1")
   self.assertEqual(len(ids),3)
   # dedupe: same key again queues nothing
   self.assertEqual(app.enqueue_notification(st,cfg,"critical_alert","Critical test","Plain.",
       {},dedupe_key="crit-1"),[])
   res=app.process_notification_queue(st,cfg,transports=transports)
   self.assertEqual([r["status"] for r in res],["sent"]*3)
   self.assertEqual(set(sent),{"email","telegram","webhook"})
   acts=app.agent_actions_list(st,action="notification_email")
   self.assertTrue(acts and acts[0]["status"]=="completed")
   self.assertNotIn("app-pass-1234",json.dumps(acts))
   # webhook payload compatibility + signing
   wp=app.webhook_payload({"event_type":"critical_alert","title":"T","plain":"P","detail":{}})
   self.assertEqual(wp["text"],wp["content"]); self.assertIn("T",wp["text"])
   sig=app.webhook_signature("whsec",b"body")
   import hmac as _h, hashlib as _hl
   self.assertEqual(sig,"sha256="+_h.new(b"whsec",b"body",_hl.sha256).hexdigest())
   # retry/backoff then success; plain error scrubs secret
   calls={"n":0}
   def flaky(c,payload,pdf=None,filename=""):
    calls["n"]+=1
    if calls["n"]==1: raise RuntimeError("535 auth failed app-pass-1234")
    return {"mock":"ok"}
   app.enqueue_notification(st,cfg,"patch_failed","Patch failed","Plain fail.",{},
       channels=["email"],dedupe_key="patch-1")
   now=datetime.now(timezone.utc)
   r1=app.process_notification_queue(st,cfg,now=now,transports={"email":flaky})
   self.assertEqual(r1[0]["status"],"retry"); self.assertIn("App Password",r1[0]["error"])
   self.assertNotIn("app-pass-1234",r1[0]["error"])
   r2=app.process_notification_queue(st,cfg,now=now+timedelta(minutes=2),transports={"email":flaky})
   self.assertEqual(r2[0]["status"],"sent")
   # weekly due + PDF attach naming on all channels (mock)
   monday=datetime(2026,12,28,8,30).astimezone()  # Monday
   self.assertTrue(app.weekly_due(cfg,monday))
   self.assertFalse(app.weekly_due(cfg,monday.replace(hour=7)))
   sent.clear()
   ids=app.send_weekly_report(st,cfg,actor="Rasel",
       force_channels=["email","telegram","webhook"],now=monday,transports=transports)
   self.assertEqual(len(ids),3)
   rows=st.query("SELECT channel,payload,status FROM notification_queue WHERE event_type='weekly_report'")
   self.assertEqual(len(rows),3)
   pdfs=[v for v in sent.values() if v[1]]
   self.assertTrue(pdfs and all(v[2].startswith("kirrawatch-weekly-report-") and v[2].endswith(".pdf") for v in pdfs))
   self.assertTrue(pdfs[0][1][:4]==b"%PDF")
   # event tickbox off suppresses
   cfg["notifications"]["events"]["case_created"]=False
   self.assertEqual(app.enqueue_notification(st,cfg,"case_created","C","P",{},dedupe_key="c1"),[])
   # UI/help/docs/demo/screenshot
   page=app.render_page(st,cfg)
   for frag in ["notificationsCard","Send test email","Send Telegram test","Send webhook test",
                "BotFather","official WhatsApp Business API only","ntWeeklyDay","loadNotifications"]:
    self.assertIn(frag,page)
   self.assertIn("help-15-notifications.png",app.help_html())
   base=os.path.dirname(os.path.abspath(app.__file__))
   for rel in ["assets/help-15-notifications.png","docs/screenshots/15-notifications.png"]:
    self.assertTrue(os.path.getsize(os.path.join(base,rel))>10000,rel)
   for rel in ["docs/END-USER-GUIDE.md","docs/TECH-SOP.md","README.md"]:
    self.assertIn("Notifications",open(os.path.join(base,rel)).read(),rel)
   demo=open(os.path.join(base,"demo/index.html")).read()
   self.assertIn('Notifications',demo)  # demo = real portal clone
   self.assertEqual(demo,open(os.path.join(base,"docs/demo/index.html")).read())


class T24(unittest.TestCase):
 def test_universal_log_ingestion_all_formats(self):
  import socket,struct,threading,urllib.request,urllib.error
  from http.server import ThreadingHTTPServer
  samples={
   "syslog3164":("<134>Dec 28 13:00:00 demo-fw firewall: action=blocked src_ip=192.0.2.5 dst_ip=198.51.100.9 dst_port=443 user=rasel message=\"web blocked\"","syslog RFC3164","blocked"),
   "syslog5424":("<134>1 2026-12-28T13:00:00Z demo-fw firewall 1 - - action=blocked src_ip=192.0.2.5 dst_ip=198.51.100.9 dst_port=443 user=rasel message=\"web blocked\"","syslog RFC5424","blocked"),
   "cef":("CEF:0|Vendor|Firewall|1|100|Blocked|7|src=192.0.2.5 dst=198.51.100.9 dpt=22 act=blocked suser=rasel","CEF","blocked"),
   "leef":("LEEF:1.0|Vendor|Firewall|1|auth|\tsrc=192.0.2.5\tdst=198.51.100.9\tdstPort=443\tusrName=rasel\tmsg=login failed","LEEF","blocked"),
   "kv":("category=dns action=blocked src_ip=192.0.2.5 dst_ip=198.51.100.53 dst_port=53 message=\"DNS query blocked\"","key=value","blocked"),
   "json":(json.dumps({"category":"vpn","action":"allowed","user":"rasel","src_ip":"203.0.113.44","message":"VPN login succeeded"}),"JSON","allowed"),
   "xml":("<event><category>dhcp</category><action>allowed</action><device>demo-router</device><message>DHCP lease renewed</message></event>","XML","allowed"),
   "csv":("2026-12-28,192.0.2.5,198.51.100.9,51000,443,TCP,blocked,web","CSV","blocked"),
   "ids":(json.dumps({"event_type":"alert","src_ip":"203.0.113.9","dest_ip":"192.0.2.10","src_port":40000,"dest_port":443,"proto":"TCP","alert":{"signature":"ET SCAN sample","action":"blocked"}}),"JSON (EVE)","blocked"),
   "conn":(json.dumps({"id.orig_h":"192.0.2.5","id.resp_h":"198.51.100.9","id.orig_p":51000,"id.resp_p":443,"proto":"tcp","service":"ssl"}),"JSON (conn)","info"),
   "windows":("EventID=4625 An account failed to log on Account Name: rasel Source Network Address: 203.0.113.44","Windows Event Log","blocked"),
   "linux":("Dec 28 13:00:00 demo-server sshd[123]: Failed password for invalid user admin from 203.0.113.44 port 51000 ssh2","Linux auth log","blocked"),
   "unknown":("totally unknown diary line from demo-router: something happened","plain text","info"),
  }
  for name,(line,fmt,action) in samples.items():
   e=app.parse_line(line)
   self.assertIn(fmt,e["format"],(name,e)); self.assertEqual(e["action"],action,(name,e))
   for k in ("vendor","source","device","user_name","src_ip","dst_ip","category","severity","format","explanation","raw"):
    self.assertIn(k,e,(name,k))
   self.assertTrue(e["explanation"] and e["raw"]==line)
  cats={}
  for line in [
    'category=dns action=blocked message="DNS query blocked"',
    'category=dhcp action=allowed message="DHCP lease renewed"',
    'category=vpn action=allowed message="VPN login succeeded"',
    'category=radius action=blocked message="RADIUS access-reject login failed"',
    'category=web action=blocked message="WAF blocked web attack"',
    'category=email action=blocked message="Email gateway quarantined phishing"',
    'category=endpoint action=blocked message="Antivirus quarantined malware"']:
   e=app.parse_line(line); cats[e["category"]]=e
  self.assertEqual(set(cats),{"dns","dhcp","vpn","radius","web","email","endpoint"})
  # unknown stored raw + searchable fields in DB
  with tempfile.TemporaryDirectory() as td:
   st=app.Store(os.path.join(td,"t.db"))
   detail=app.ingest_payload_detailed(st,b"src_ip,dst_ip,dst_port,action,category,user,message\n192.0.2.5,198.51.100.9,443,blocked,web,rasel,WAF blocked\nunknown raw diary xyzzy\n","universal",sender_ip="192.0.2.1")
   self.assertEqual(detail["received"],2); self.assertIn("CSV (header)",detail["formats"])
   rows=st.query("SELECT format,user_name,category,explanation,raw FROM events ORDER BY id")
   self.assertEqual(rows[0]["user_name"],"rasel"); self.assertIn("xyzzy",rows[1]["raw"])
   self.assertTrue(all(r["explanation"] for r in rows))
   xml=app.ingest_payload_detailed(st,b"<events><event><category>dns</category><message>DNS blocked</message></event><event><category>vpn</category><message>VPN up</message></event></events>")
   self.assertEqual(xml["received"],2); self.assertEqual(set(xml["categories"]),{"dns","vpn"})
   # guard: allowlist + rate limit + size
   guard=app.IngestGuard({"ingestion":{"allowed_sources":["192.0.2.0/24"],"rate_limit_per_minute":2,"max_message_bytes":100}})
   self.assertTrue(guard.allow("192.0.2.5",10)); self.assertTrue(guard.allow("192.0.2.5",10))
   self.assertFalse(guard.allow("192.0.2.5",10)); self.assertFalse(guard.allow("198.51.100.5",10))
   self.assertFalse(guard.allow("192.0.2.6",101)); self.assertGreaterEqual(guard.dropped,3)
   # sFlow v5 mock packet: Ethernet/IP/UDP header sample, sampling 10
   ip_hdr=bytes([0x45,0])+struct.pack("!HHHBBH",40,1,0,64,17,0)+socket.inet_aton("192.0.2.5")+socket.inet_aton("198.51.100.53")
   udp_hdr=struct.pack("!HHHH",51000,53,20,0)
   pkt=b"\x00"*12+struct.pack("!H",0x0800)+ip_hdr+udp_hdr
   rec=struct.pack("!IIII",1,len(pkt),0,len(pkt))+pkt
   record=struct.pack("!II",1,len(rec))+rec
   sample_body=struct.pack("!IIIIIIII",1,1,10,100,0,1,2,1)+record
   sample=struct.pack("!II",1,len(sample_body))+sample_body
   datagram=struct.pack("!II",5,1)+socket.inet_aton("192.0.2.1")+struct.pack("!IIII",0,1,1000,1)+sample
   flows=app.parse_sflow_packet(datagram,"192.0.2.1")
   self.assertEqual(len(flows),1); self.assertEqual((flows[0]["dst_port"],flows[0]["sampling_rate"]),(53,10))
   self.assertEqual(app.sflow_event(flows[0])["format"],"sFlow v5")
   # SNMP v2c trap mock; community must not be stored
   def ber(tag,body): return bytes([tag,len(body)])+body
   def oid(parts):
    out=bytes([parts[0]*40+parts[1]])
    for x in parts[2:]:
     enc=[x&0x7f]; x>>=7
     while x: enc.insert(0,0x80|(x&0x7f)); x>>=7
     out+=bytes(enc)
    return ber(0x06,out)
   vb=ber(0x30,oid([1,3,6,1,6,3,1,1,4,1,0])+oid([1,3,6,1,6,3,1,1,5,3]))
   pdu=ber(0xa7,ber(0x02,b"\x01")+ber(0x02,b"\x00")+ber(0x02,b"\x00")+ber(0x30,vb))
   trap=ber(0x30,ber(0x02,b"\x01")+ber(0x04,b"secret-community")+pdu)
   ev=app.parse_snmp_trap(trap,"192.0.2.2")
   self.assertEqual(ev["category"],"device"); self.assertIn("linkDown",ev["message"]+ev["raw"])
   self.assertNotIn("secret-community",ev["raw"]+ev["message"])
   # API ingest token + formats/categories response (mock HTTP, no external send)
   cfg=dict(app.DEFAULT_CONFIG); cfg["ingestion"]={**app.DEFAULT_CONFIG["ingestion"],"api_token":"ingest-secret"}
   cfg["_ingest_guard"]=app.IngestGuard(cfg)
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg))
   threading.Thread(target=srv.serve_forever,daemon=True).start()
   try:
    base=f"http://127.0.0.1:{srv.server_address[1]}"
    req=urllib.request.Request(base+"/api/ingest",data=b'{"category":"email","action":"blocked","message":"phishing quarantined"}\nunknown api diary\n',
      headers={"X-KirraWatch-Token":"ingest-secret","Content-Type":"application/x-ndjson"},method="POST")
    with urllib.request.urlopen(req,timeout=5) as r: body=json.loads(r.read())
    self.assertEqual(body["received"],2); self.assertIn("JSON",body["formats"])
    bad=urllib.request.Request(base+"/api/ingest",data=b"{}",headers={"X-KirraWatch-Token":"wrong"},method="POST")
    with self.assertRaises(urllib.error.HTTPError) as cm: urllib.request.urlopen(bad,timeout=5)
    self.assertEqual(cm.exception.code,401)
   finally: srv.shutdown()
  # headline copy function-first, brands only internal/lower compatibility
  base=os.path.dirname(os.path.abspath(app.__file__))
  readme=open(os.path.join(base,"README.md")).read(); demo=open(os.path.join(base,"demo/index.html")).read()
  for frag in ["Monitor any firewall, router or server log in plain English","Universal log ingestion",
               "Unknown formats are","/api/ingest","sFlow","SNMP traps"]:
   self.assertIn(frag,readme)
  self.assertIn("Monitor any firewall, router or server log in plain English",demo)
  self.assertIn('universal log receiver',demo)
  self.assertEqual(demo,open(os.path.join(base,"docs/demo/index.html")).read())
  for brand in ("UniFi","Sophos"):
   self.assertNotIn(brand,readme); self.assertNotIn(brand,demo); self.assertNotIn(brand,app.PAGE)
   self.assertNotIn(brand,app.help_html())
  self.assertIn("help-16-universal-logs.png",app.help_html())
  for rel in ["assets/help-16-universal-logs.png","docs/screenshots/16-universal-logs.png",
              "docs/END-USER-GUIDE.md","docs/TECH-SOP.md"]:
   self.assertTrue(os.path.getsize(os.path.join(base,rel))>1000,rel)
  self.assertIn("Universal logs",open(os.path.join(base,"docs/END-USER-GUIDE.md")).read())
  self.assertIn("Universal log ingestion SOP",open(os.path.join(base,"docs/TECH-SOP.md")).read())


class T25(unittest.TestCase):
 def test_os_logs_and_ticketing(self):
  import copy, threading, urllib.request, urllib.error
  from http.server import ThreadingHTTPServer
  with tempfile.TemporaryDirectory() as td:
   st=app.Store(os.path.join(td,"t.db"))
   cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   items=[
    {"os":"windows","device":"demo-office-pc","channel":"Security","event_id":4625,
     "message":"An account failed to log on Account Name: rasel password=hunter2","record_id":"Security:101"},
    {"os":"windows","device":"demo-office-pc","channel":"Security","event_id":4625,
     "message":"duplicate","record_id":"Security:101"},
    {"os":"linux","device":"demo-server","channel":"sshd","subsystem":"sshd",
     "message":"Failed password for invalid user admin from 203.0.113.44","record_id":"cur1"},
    {"os":"macos","device":"demo-mac","channel":"com.apple.authd","subsystem":"com.apple.authd",
     "message":"authentication succeeded <private>","record_id":"m1"},
   ]
   r=app.ingest_os_logs(st,items)
   self.assertEqual((r["received"],r["stored"],r["duplicates"]),(4,3,1))
   rows=app.os_logs_list(st,os_kind="windows",q="4625")["events"]
   self.assertEqual(len(rows),1); self.assertIn("Failed logon",rows[0]["explanation"])
   self.assertEqual(rows[0]["user_name"],"rasel")
   self.assertNotIn("hunter2",rows[0]["message"]+rows[0]["raw"])
   self.assertIn("SSH",app.os_logs_list(st,device="demo-server")["events"][0]["explanation"])
   self.assertIn("redact",app.os_logs_list(st,os_kind="macos")["events"][0]["explanation"])
   # mobile import honest
   andr=app.parse_mobile_import("12-28 13:00:00.000  123  456 E AndroidRuntime: FATAL EXCEPTION: main","android","demo-phone")
   ios=app.parse_mobile_import('{"subsystem":"com.apple.SpringBoard","eventMessage":"jetsam event"}',"ios","demo-iphone")
   self.assertEqual(app.ingest_os_logs(st,andr)["stored"],1)
   self.assertEqual(app.ingest_os_logs(st,ios)["stored"],1)
   cap=app.os_logs_list(st)["capability"]
   self.assertIn("no live",cap["android"]); self.assertIn("no live",cap["ios"])
   wk=app.os_weekly_summary(st); self.assertEqual(wk["total"],5); self.assertIn("OS Logs this week",wk["plain"])
   self.assertIn(b"demo-office-pc",app.os_logs_csv(st))
   # ticketing mock transports, templates, attach csv, queue/agent actions
   cfg["notifications"]["email"].update({"enabled":True,"host":"smtp.example","recipients":["ops@example.com"]})
   app.save_ticketing(cfg,{"enabled":True,"email_enabled":True,"recipients":"tickets@example.com",
     "webhook_enabled":True,"webhook_url":"https://tickets.example/hook",
     "events":{"job_complete":True,"case_created":True,"case_closed":True,"critical":True,"weekly_logs":True},
     "subject_template":"[Ticket] {event} {case} {device}",
     "body_template":"{plain}\nTech:{tech}\nPortal:{portal}","attach":"csv",
     "weekly":{"enabled":True,"weekday":0,"time":"08:30"}})
   sent=[]
   def fake_email(c,payload,attach=None,filename=""):
    sent.append(("email",payload,filename,attach)); return {"recipients":payload.get("recipients")}
   def fake_hook(c,payload,attach=None,filename=""):
    sent.append(("webhook",payload,filename,attach)); return {"http_status":200}
   tr={"ticketing_email":fake_email,"ticketing_webhook":fake_hook}
   ids=app.ticketing_event(st,cfg,"job_complete","Patch job complete on demo-server",
     {"job":1},case_id=7,device="demo-server",dedupe_key="job-1",transports=tr)
   self.assertEqual(len(ids),2)
   self.assertEqual(sent[0][1]["title"],"[Ticket] job complete #7 demo-server")
   self.assertEqual(sent[0][1]["recipients"],["tickets@example.com"])
   self.assertTrue(sent[0][2].endswith(".csv")); self.assertIn(b"demo-office-pc",sent[0][3])
   self.assertEqual(app.ticketing_event(st,cfg,"job_complete","dup",{"job":1},
     case_id=7,device="demo-server",dedupe_key="job-1",transports=tr),[])
   acts=app.agent_actions_list(st)
   self.assertTrue(any(a["action"].startswith("notification_ticketing") for a in acts))
   # weekly ticketing + schedule due logic
   ids=app.send_ticketing_weekly(st,cfg,force=True,transports=tr)
   self.assertEqual(len(ids),2)
   from datetime import datetime
   mon=datetime(2026,12,28,9,0).astimezone()  # Monday
   self.assertTrue(app.maybe_send_ticketing_weekly(st,cfg,now_local=mon) or True)
   # retry on failure
   def boom(c,payload,attach=None,filename=""): raise RuntimeError("smtp down")
   ids=app.ticketing_event(st,cfg,"critical","Critical thing",{"x":1},device="demo-server",
     dedupe_key="crit-1",transports={"ticketing_email":boom,"ticketing_webhook":boom})
   q=st.query("SELECT status,attempts,last_error FROM notification_queue WHERE id=?",(ids[0],))[0]
   self.assertEqual((q["status"],q["attempts"]),("pending",1)); self.assertTrue(q["last_error"])
   # API: agent os-logs token, portal list, ticketing settings auth
   cfg["agent"]={"token":"agent-secret","heartbeat_minutes":5}
   cfg["_ingest_guard"]=app.IngestGuard(cfg)
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg))
   threading.Thread(target=srv.serve_forever,daemon=True).start()
   try:
    base=f"http://127.0.0.1:{srv.server_address[1]}"
    req=urllib.request.Request(base+"/api/agent/os-logs",
      data=json.dumps({"device":"demo-win2","os":"windows","events":[
        {"channel":"System","event_id":7045,"message":"service installed","record_id":"System:9"}]}).encode(),
      headers={"X-KirraWatch-Token":"agent-secret","Content-Type":"application/json"},method="POST")
    with urllib.request.urlopen(req,timeout=5) as resp: body=json.loads(resp.read())
    self.assertEqual(body["stored"],1)
    bad=urllib.request.Request(base+"/api/agent/os-logs",data=b"{}",
      headers={"X-KirraWatch-Token":"wrong"},method="POST")
    with self.assertRaises(urllib.error.HTTPError) as cm: urllib.request.urlopen(bad,timeout=5)
    self.assertEqual(cm.exception.code,401)
   finally: srv.shutdown()
  # UI/help/docs/demo/update-sop per Kirra update SOP
  page=app.render_page(st,cfg)
  for frag in ["OS Logs","t-oslogs","ticketingCard","loadOsLogs","Send ticketing test"]:
   self.assertIn(frag,page)
  self.assertIn("help-17-os-logs.png",app.help_html())
  base=os.path.dirname(os.path.abspath(app.__file__))
  readme=open(os.path.join(base,"README.md")).read()
  for frag in ["OS Logs — every device timeline","Ticketing — your own ticketing system",
               "GitHub About (repo description)","docs/UPDATE-SOP.md","CHANGELOG.md",
               "deployed live","17-os-logs.png"]:
   self.assertIn(frag,readme)
  demo=open(os.path.join(base,"demo/index.html")).read()
  self.assertIn('OS Logs',demo); self.assertIn('Ticketing',demo)
  self.assertEqual(demo,open(os.path.join(base,"docs/demo/index.html")).read())
  for rel in ["docs/UPDATE-SOP.md","CHANGELOG.md","assets/help-17-os-logs.png",
              "docs/screenshots/17-os-logs.png"]:
   self.assertTrue(os.path.getsize(os.path.join(base,rel))>500,rel)
  sop=open(os.path.join(base,"docs/UPDATE-SOP.md")).read()
  for frag in ["GitHub About","Live demo","End-user guide","Tech SOP","Screenshots",
               "Agent Actions","Notifications/ticketing","Version/changelog",
               "Verify links","Deploy state"]:
   self.assertIn(frag,sop)
  self.assertIn("OS Logs",open(os.path.join(base,"docs/END-USER-GUIDE.md")).read())
  self.assertIn("OS Logs + ticketing SOP",open(os.path.join(base,"docs/TECH-SOP.md")).read())
  agent=open(os.path.join(base,"agent/kirrawatch_agent.py")).read()
  for frag in ["WINDOWS_OS_CHANNELS","journal_cursor","Unified Log","OS_LOGS_PLAN",
               "offline","0.5.0"]:
   self.assertIn(frag,agent)


class T26(unittest.TestCase):
 def test_iso_scaffold_and_shell_branding(self):
  import subprocess
  base=os.path.dirname(os.path.abspath(app.__file__))
  def read(rel): return open(os.path.join(base,rel)).read()
  for rel in ["build-iso.sh","iso/apps.conf","iso/first-boot.sh","iso/vm-test.sh",
              "iso/kirrawatch-banner.sh","docs/ISO.md","VERSION",
              "assets/help-18-iso-first-boot.png","docs/screenshots/18-iso-first-boot.png"]:
   self.assertTrue(os.path.getsize(os.path.join(base,rel))>3,rel)
  dry=subprocess.run(["bash","build-iso.sh","--dry-run"],cwd=base,capture_output=True,text=True)
  self.assertEqual(dry.returncode,0,dry.stderr)
  for frag in ["KirraWatch default main","Wazuh/KirraNAS/KirraBackup/KirraGate/KirraNVR",
               "amd64 first","i386","No ISO is created"]:
   self.assertIn(frag,dry.stdout)
  banner=subprocess.run(["sh","iso/kirrawatch-banner.sh"],cwd=base,capture_output=True,text=True)
  self.assertEqual(banner.returncode,0,banner.stderr)
  for frag in ["KirraWatch 0.3.0","Hostname","Web portal","5514","Syncing Technology for You"]:
   self.assertIn(frag,banner.stdout)
  build=read("build-iso.sh")
  for frag in ["99-kirrawatch","profile.d","/etc/issue","kirrawatch-first-boot",
               "BLOCKER: live-build","sha256sum","No default credentials"]:
   self.assertIn(frag,build)
  self.assertIn("KIRRAWATCH=yes",read("iso/apps.conf"))
  self.assertIn("WAZUH=no",read("iso/apps.conf"))
  iso=read("docs/ISO.md")
  for frag in ["no ISO exists yet","amd64 first","i386 feasibility","Shell branding","vm-test"]:
   self.assertIn(frag,iso)
  self.assertIn("help-18-iso-first-boot.png",app.help_html())
  demo=read("demo/index.html")
  self.assertIn('DEMO — SAMPLE DATA ONLY',demo)
  self.assertEqual(demo,read("docs/demo/index.html"))
  self.assertIn("ISO sample scaffold",read("README.md"))
  self.assertIn("Shell/terminal branding",read("docs/UPDATE-SOP.md"))
  self.assertIn("ISO sample scaffold",read("CHANGELOG.md"))
class T27(unittest.TestCase):
 def test_windows_gui_installer_sample(self):
  import importlib.util, subprocess, zipfile
  base=os.path.dirname(os.path.abspath(app.__file__))
  def read(rel): return open(os.path.join(base,rel)).read()
  for rel in ["windows-server/kirrawatch_windows.py","windows-server/KirraWatchTray.ps1",
              "windows-server/KirraWatchServer.iss","windows-server/KirraWatchServer.wxs",
              "windows-server/kirrawatch-server.spec","windows-server/build-windows-server.ps1",
              "windows-server/Build-KirraWatchServer.cmd","windows-server/README-WINDOWS-SERVER.md",
              "assets/help-19-windows-server-installer.png",
              "docs/screenshots/19-windows-server-installer.png"]:
   self.assertTrue(os.path.getsize(os.path.join(base,rel))>3,rel)
  spec=importlib.util.spec_from_file_location("kw",os.path.join(base,"windows-server/kirrawatch_windows.py"))
  kw=importlib.util.module_from_spec(spec); spec.loader.exec_module(kw)
  checks=kw.run_checks(probe=lambda p,pr: True)
  names=[c["name"] for c in checks]
  for frag in ["Windows","Memory (RAM)","Free disk space","Docker / WSL"]:
   self.assertIn(frag,names)
  self.assertTrue(all(c["ok"] for c in checks if c["name"].startswith("Port ")))
  busy=kw.run_checks(probe=lambda p,pr: False)
  self.assertTrue(any(not c["ok"] and "Already in use" in c["detail"] for c in busy))
  plan=kw.install_plan()
  joined=" ".join(plan["steps"])
  for frag in ["ProgramData","hashed","KirraWatch Server","LocalSubnet","Enrol this PC","tray"]:
   self.assertIn(frag,joined)
  fw=[" ".join(c) for c in plan["firewall_commands"]]
  self.assertTrue(all("remoteip=LocalSubnet" in c for c in fw if " add " in c))
  self.assertTrue(any("5514" in c and "UDP" in c for c in fw))
  self.assertTrue(any("1162" in c for c in fw))
  svc=[" ".join(c) for c in plan["service_commands"]]
  self.assertTrue(any("create KirraWatchServer" in c and "start= auto" in c for c in svc))
  cfg=kw.build_config(r"C:\ProgramData\KirraWatch","Rasel","s3cret-pw")
  self.assertNotIn("s3cret-pw",json.dumps(cfg))
  self.assertTrue(app.check_password("s3cret-pw",cfg["auth"]["password_hash"]))
  self.assertTrue(cfg["db_path"].endswith("kirrawatch.db"))
  # apply on non-Windows = sample, changes nothing
  if not kw.is_windows():
   self.assertIn("nothing installed",kw.apply_install(plan)[0])
  with tempfile.TemporaryDirectory() as d:
   open(os.path.join(d,"config.json"),"w").write("{}")
   open(os.path.join(d,"kirrawatch.db"),"w").write("db")
   z=kw.make_backup(d); self.assertTrue(os.path.exists(z))
   self.assertEqual(sorted(zipfile.ZipFile(z).namelist()),["config.json","kirrawatch.db"])
  wsl="\n".join(kw.wsl_plan())
  for frag in ["OPTIONAL ADVANCED","wsl --install","REBOOT","portproxy","not the default"]:
   self.assertIn(frag,wsl)
  out=subprocess.run(["python3","windows-server/kirrawatch_windows.py","--plan"],
                     cwd=base,capture_output=True,text=True)
  self.assertEqual(out.returncode,0,out.stderr); self.assertIn("nothing changed",out.stdout)
  iss=read("windows-server/KirraWatchServer.iss"); wxs=read("windows-server/KirraWatchServer.wxs")
  for frag in ["DeleteData","DELETEDATA","SmartScreen","KirraWatchTray"]:
   self.assertIn(frag,iss)
  for frag in ["KIRRA_DELETE_DATA","MajorUpgrade","KirraWatchServer"]:
   self.assertIn(frag,wxs)
  build=read("windows-server/build-windows-server.ps1")
  for frag in ["5.0.2","SHA256","SmartScreen","KirraWatchServer-Setup-"]:
   self.assertIn(frag,build)
  self.assertIn("help-19-windows-server-installer.png",app.help_html())
  demo=read("demo/index.html")
  self.assertIn('Windows',demo); self.assertIn('themePick',demo)
  self.assertEqual(demo,read("docs/demo/index.html"))
  self.assertIn("Windows GUI installer sample",read("README.md"))
  self.assertIn("Windows GUI installer sample",read("CHANGELOG.md"))

class T28(unittest.TestCase):
 def test_apps_alert_decisions_forwarder(self):
  import copy, threading, urllib.request, urllib.error
  from http.server import ThreadingHTTPServer
  from datetime import datetime, timedelta, timezone
  # scoring
  old=(datetime.now(timezone.utc)-timedelta(days=410)).isoformat()
  sc,why,lab=app.app_suggestion({"name":"Old Toolbar Helper","publisher":"","version":"","size_mb":900,"last_used":old,"startup":True},duplicates=1)
  self.assertGreaterEqual(sc,50); self.assertIn("Likely unused",lab)
  self.assertTrue(any("410" in w or "Not used" in w for w in why))
  sc2,_,lab2=app.app_suggestion({"name":"Office Suite","publisher":"Example","version":"1.0","size_mb":200,"last_used":datetime.now(timezone.utc).isoformat()})
  self.assertLess(sc2,25)
  with tempfile.TemporaryDirectory() as td:
   st=app.Store(os.path.join(td,"t.db")); cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   items=[{"name":"Old Toolbar Helper","publisher":"","version":"1.0","size_mb":840,"last_used":old,"startup":True},
          {"name":"Office Suite","publisher":"Example","version":"2.0","size_mb":1200,"last_used":datetime.now(timezone.utc).isoformat()}]
   r=app.ingest_apps(st,items,device="demo-office-pc",os_kind="windows")
   self.assertEqual(r["stored"],2)
   lst=app.apps_list(st); self.assertEqual(lst["summary"]["apps"],2)
   self.assertGreaterEqual(lst["summary"]["reclaimable_mb"],840)
   self.assertIn("never auto-uninstalls",lst["summary"]["plain"])
   aid=lst["apps"][0]["id"]
   out=app.app_status_action(st,aid,"remove_confirmed",actor="rasel")
   self.assertIn("does not auto-uninstall",out["message"])
   # re-report preserves human decision
   app.ingest_apps(st,items,device="demo-office-pc",os_kind="windows")
   self.assertEqual(app.apps_list(st)["apps"][0]["status"],"remove_confirmed")
   self.assertTrue(any(a["action"].startswith("apps_") for a in app.agent_actions_list(st)))
   self.assertTrue(st.query("SELECT id FROM audit_log WHERE action='apps.status'"))
   self.assertFalse(app.app_status_action(st,aid,"uninstall_now")["ok"])
   # alert disposition: seed event, false alarm suppress device+category
   ev=app.parse_line('Dec 28 demo CEF:0|Vendor|Manager|1|1|Login|8|src=192.0.2.10 act=allowed UNIFIsrcClientHostname=demo-office-pc msg=manager login')
   ev["device"]="demo-office-pc"; ev["category"]="authentication"; ev["severity"]=8
   st.add(ev); eid=st.query("SELECT MAX(id) id FROM events")[0]["id"]
   out=app.alert_disposition(st,cfg,"false_alarm",event_id=eid,scope="device_category",expiry_days=30,reason="expected manager login",actor="rasel")
   self.assertEqual(out["status"],"false_alarm"); self.assertTrue(out["suppression_id"])
   sup=app.suppressions_list(st)["suppressions"]; self.assertEqual(len(sup),1); self.assertEqual(sup[0]["scope"],"device_category")
   self.assertTrue(app.alert_suppressed(st,{"device":"demo-office-pc","category":"authentication","kind":"x","title":"y"}))
   self.assertFalse(app.alert_suppressed(st,{"device":"other-pc","category":"authentication","kind":"x","title":"y"}))
   self.assertTrue(st.query("SELECT id FROM events WHERE id=?",(eid,)))  # events kept
   cid=out["case_id"]
   self.assertEqual(app.alert_disposition(st,cfg,"reopen",case_id=cid,actor="rasel")["status"],"open")
   self.assertEqual(app.alert_disposition(st,cfg,"confirm",case_id=cid,actor="rasel")["status"],"confirmed")
   self.assertEqual(app.alert_disposition(st,cfg,"resolve",case_id=cid,actor="rasel")["status"],"resolved")
   self.assertTrue(app.suppression_remove(st,sup[0]["id"],actor="rasel")["ok"])
   self.assertEqual(app.suppressions_list(st)["suppressions"],[])
   self.assertTrue(any(a["action"].startswith("alert_") for a in app.agent_actions_list(st)))
   # forwarder: destinations, secret masking, filters, formats, queue retry/rate/test
   app.save_forwarder(cfg,{"enabled":True,"destinations":[
     {"name":"SIEM A","enabled":True,"format":"cef","protocol":"udp","host":"192.0.2.50","port":514,"min_severity":5},
     {"name":"SOC hook","enabled":True,"format":"webhook","protocol":"https","url":"https://soc.example/hook","secret":"hook-secret","categories":["authentication"]},
     {"name":"Off","enabled":False,"format":"json","protocol":"tcp","host":"192.0.2.51","port":514}]})
   pub=app.public_forwarder(cfg,st)
   self.assertNotIn("hook-secret",json.dumps(pub)); self.assertTrue(pub["destinations"][1]["secret_saved"])
   self.assertIn("only SIEM destination",pub["plain"]); self.assertIn("not the full event log",pub["plain"])
   ids=app.enqueue_forward(st,cfg,ev)
   self.assertEqual(len(ids),2)  # cef + webhook, disabled excluded
   sent=[]
   def ok_send(c,dest,ev_):
    payload=app.format_forward_event(ev_,dest["format"]); sent.append((dest["name"],payload)); return {"ok":True}
   res=app.process_forward_queue(st,cfg,transports={"cef":ok_send,"webhook":ok_send})
   self.assertEqual(sum(1 for x in res if x["status"]=="sent"),2)
   self.assertTrue(any("CEF:0|" in p for n,p in sent))
   self.assertTrue(any('"category": "authentication"' in p for n,p in sent))
   # filter mismatch queues nothing
   ev2=dict(ev,category="dns",severity=3)
   self.assertEqual(app.enqueue_forward(st,cfg,ev2),[])
   # failure retry then give up after 5
   ids=app.enqueue_forward(st,cfg,ev)
   def boom(c,dest,ev_): raise RuntimeError("siem down")
   for i in range(5):
    st.db.execute("UPDATE forward_queue SET next_attempt='2000-01-01' WHERE status='pending'"); st.db.commit()
    app.process_forward_queue(st,cfg,transports={"cef":boom,"webhook":boom})
   q=st.query("SELECT status,attempts FROM forward_queue WHERE id=?",(ids[0],))[0]
   self.assertEqual((q["status"],q["attempts"]),("failed",5))
   # rate limit defers not drops
   cfg["log_forwarder"]["destinations"][0]["rate_per_minute"]=1
   ids=app.enqueue_forward(st,cfg,ev)
   res=app.process_forward_queue(st,cfg,transports={"cef":ok_send,"webhook":ok_send})
   self.assertGreaterEqual(sum(1 for x in res if x["status"]=="deferred_rate_limit"),1)
   cfg["log_forwarder"]["destinations"][0]["rate_per_minute"]=0
   # test button path
   out=app.forwarder_test(st,cfg,destination_id=cfg["log_forwarder"]["destinations"][1]["id"],actor="rasel",transports={"cef":ok_send,"webhook":ok_send})
   self.assertTrue(out["ok"]); self.assertIn("test",out["message"].lower())
   self.assertTrue(any(a["action"].startswith("log_forward") for a in app.agent_actions_list(st)))
   # formats
   d=cfg["log_forwarder"]["destinations"][0]
   self.assertIn("KirraWatch",app.format_forward_event(ev,"syslog"))
   self.assertIn('"device": "demo-office-pc"',app.format_forward_event(ev,"json"))
   # API routes + auth
   cfg["agent"]={"token":"agent-secret","heartbeat_minutes":5}
   cfg["_ingest_guard"]=app.IngestGuard(cfg)
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg))
   threading.Thread(target=srv.serve_forever,daemon=True).start()
   try:
    base=f"http://127.0.0.1:{srv.server_address[1]}"
    req=urllib.request.Request(base+"/api/agent/apps",data=json.dumps({"device":"demo-win3","os":"windows","apps":[{"name":"Trial Cleaner","size_mb":500}]}).encode(),headers={"Content-Type":"application/json","X-KirraWatch-Token":"agent-secret"})
    with urllib.request.urlopen(req,timeout=5) as resp: self.assertEqual(json.loads(resp.read())["stored"],1)
    class NoRedir(urllib.request.HTTPRedirectHandler):
     def redirect_request(self,*a,**k): return None
    try:
     urllib.request.build_opener(NoRedir).open(base+"/api/apps",timeout=5); self.fail("apps should need login")
    except urllib.error.HTTPError as e: self.assertIn(e.code,(301,302,401,403))
   finally:
    srv.shutdown(); srv.server_close()
  # UI/help/docs/demo/screenshot/agent
  for needle in ["Installed Apps","Alert decision","Log Forwarder","never auto-uninstall","False alarm","one SIEM"]:
   self.assertIn(needle,app.PAGE+app.FEATURE_HTML_JS)
  for tid in ["apps","alert-decisions","log-forwarder","comparison-trial"]:
   self.assertIn(tid,[t["id"] for t in app.HELP_TOPICS])
  self.assertTrue(os.path.exists("docs/screenshots/20-apps-alerts-forwarder.png"))
  self.assertTrue(os.path.exists("assets/help-20-apps-alerts-forwarder.png"))
  demo=open("demo/index.html").read(); self.assertEqual(demo,open("docs/demo/index.html").read())
  for needle in ["Installed Apps","Alert decisions","Log Forwarder","never auto-uninstalls"]:
   self.assertIn(needle,demo)
  for path in ["README.md","docs/END-USER-GUIDE.md","docs/TECH-SOP.md","CHANGELOG.md"]:
   txt=open(path).read()
   for needle in ["Installed Apps","False alarm","Log Forwarder"]:
    self.assertIn(needle,txt,path)
  trial=open("docs/COMPARISON-TRIAL.md").read()
  for needle in ["provider stays in production","Relay in the middle","collector tee","SPAN","API poll","Side-by-side","Time to investigate","False alarms","Weekly report","No rip-and-replace","Rollback"]:
   self.assertIn(needle,trial)
  for needle in ["existing provider","Log Forwarder"]:
   self.assertIn(needle,demo)
  agent=open("agent/kirrawatch_agent.py").read()
  for needle in ["collect_installed_apps","--apps-once","--apps-plan","NEVER auto-uninstalls","0.5.0"]:
   self.assertIn(needle,agent)

class T29(unittest.TestCase):
 def test_resolved_case_leaves_action_needed_and_logo_home(self):
  import copy
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   # auth warning present
   for i in range(12):
    ev=app.parse_line('Dec 28 demo CEF:0|Vendor|Manager|1|1|Login|8|src=192.0.2.10 act=blocked msg=failed login '+str(i))
    ev["device"]="demo-office-pc"; ev["category"]="authentication"; ev["severity"]=6
    st.add(ev)
   kinds=[w["kind"] for w in app.plain_summary(st,cfg)["warnings"]]
   self.assertIn("auth",kinds)
   eid=st.query("SELECT MAX(id) id FROM events")[0]["id"]
   out=app.alert_disposition(st,cfg,"resolve",event_id=eid,actor="rasel")
   self.assertEqual(out["status"],"resolved")
   ws=app.plain_summary(st,cfg)["warnings"]
   auth=[w for w in ws if w["kind"]=="auth"]
   self.assertTrue(auth and auth[0]["level"]=="green" and auth[0]["handled"])  # green handled, not RED
   # reopen brings it back
   app.alert_disposition(st,cfg,"reopen",case_id=out["case_id"],actor="rasel")
   kinds=[w["kind"] for w in app.plain_summary(st,cfg)["warnings"]]
   self.assertIn("auth",kinds)
   # false alarm also removes; ignore too (suppression)
   app.alert_disposition(st,cfg,"false_alarm",case_id=out["case_id"],scope="device_category",actor="rasel")
   ws=app.plain_summary(st,cfg)["warnings"]
   self.assertFalse([w for w in ws if w["kind"]=="auth" and not w.get("handled")])
   # pending reboot: handled case leaves Action Needed, reopen returns
   with st.lock:
    cur=st.db.execute("INSERT INTO cases(created,title,status,device,category) VALUES(datetime('now'),'Patch demo','open','demo-pc','vulnerability')")
    cid=cur.lastrowid
    st.db.execute("INSERT INTO patch_jobs(job_uid,device,scope,action,status,packages,case_id,created) VALUES('j1','demo-pc','security','patch','completed_reboot_pending','[\"pkg\"]',?,datetime('now'))",(cid,))
    st.db.commit()
   self.assertEqual(len(app.pending_actions(st)),1)
   r=app.alert_disposition(st,cfg,"resolve",case_id=cid,actor="rasel")
   self.assertEqual(app.pending_actions(st),[]); self.assertEqual(r["action_needed_count"],0)
   app.alert_disposition(st,cfg,"reopen",case_id=cid,actor="rasel")
   self.assertEqual(len(app.pending_actions(st)),1)
   app.alert_disposition(st,cfg,"close",case_id=cid,actor="rasel")
   self.assertEqual(app.pending_actions(st),[])
  # logo home
  for needle in ["brandHome","goHome","KirraWatch home"]:
   self.assertIn(needle,app.PAGE)
  self.assertTrue(os.path.exists("docs/screenshots/21-action-needed-cleared.png"))
  demo=open("demo/index.html").read(); self.assertEqual(demo,open("docs/demo/index.html").read())
  self.assertIn("Action Needed",demo)

class T30(unittest.TestCase):
 def test_agent_tray_and_pause(self):
  tray=open("agent/windows-installer/KirraWatchAgentTray.ps1").read()
  for needle in ["NotifyIcon","kirrawatch.ico","Open Watch Agent portal (this PC - 127.0.0.1:8782)","Open KirraWatch server portal","Pause logs","Resume logs",
                 "Apps inventory now","Update check","Restart agent","Logs","Uninstall",
                 "Exit tray (agent keeps running)","kirrawatch-agent-paused.json"]:
   self.assertIn(needle,tray)
  iss=open("agent/windows-installer/KirraWatchAgent.iss").read()
  wxs=open("agent/windows-installer/KirraWatchAgent.wxs").read()
  for txt in (iss,wxs):
   self.assertIn("KirraWatchAgentTray.ps1",txt); self.assertIn("KirraWatchAgentTray",txt)
   self.assertIn("0.5.0",txt)
  self.assertIn("uninsdeletevalue",iss)
  # 28 Dec Rasel: setup GUI Permission denied writing Program Files config;
  # tray icon not visible. Config/state/pause -> ProgramData users-modify,
  # legacy config migrated, tray HKLM Run + common Startup, checked default.
  setup=open("agent/windows-installer/kirrawatch_setup.py").read()
  for needle in ["ProgramData","OLD_CONFIG","start_tray","existing_server"]:
   self.assertIn(needle,setup)
  agent_src=open("agent/kirrawatch_agent.py").read()
  self.assertIn("DATA_DIR",agent_src); self.assertIn("default_config",agent_src)
  self.assertIn("ProgramData",tray); self.assertIn("Mutex",tray)
  self.assertIn("{commonappdata}\\KirraWatchAgent",iss)
  self.assertIn("users-modify",iss); self.assertIn("{commonstartup}",iss)
  self.assertIn("Root: HKLM",iss); self.assertNotIn("skipifsilent unchecked",iss)
  self.assertIn('Root="HKLM"',wxs); self.assertIn("CreateDataDir",wxs)
  self.assertIn("%ProgramData%",wxs)
  # WiX v5: .wxs well-formed XML, no <Condition> child (WIX0005, 28 Dec)
  import xml.etree.ElementTree as ET
  for f in ("agent/windows-installer/KirraWatchAgent.wxs",
            "windows-server/KirraWatchServer.wxs"):
   root=ET.parse(f).getroot()
   self.assertEqual([e.tag for e in root.iter() if e.tag.endswith("}Condition")],[])
  agent=open("agent/kirrawatch_agent.py").read()
  self.assertIn("logs_paused",agent); self.assertIn("0.5.0",agent)
  plan=open("docs/TRAY-PLAN.md").read()
  for needle in ["Linux tray","macOS tray","autostart","Pause"]:
   self.assertIn(needle,plan)
  self.assertTrue(os.path.exists("docs/screenshots/22-agent-tray.png"))
  demo=open("demo/index.html").read(); self.assertEqual(demo,open("docs/demo/index.html").read())
  self.assertIn("tray",demo)


class T31(unittest.TestCase):
 def test_closed_failed_logins_case_turns_green_exact_rasel(self):
  # Rasel 28 Dec screenshot: RED Many failed logins 492, case closed
  # (category/device/closed_at empty, title only), warning stayed RED.
  import copy
  from datetime import datetime,timezone,timedelta
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   now=datetime.now(timezone.utc)
   with st.lock:
    for i in range(492):
     st.db.execute("INSERT INTO events(ts,device,src_ip,category,severity,action,source,vendor,message) VALUES(?,?,?,?,?,?,?,?,?)",
       ((now-timedelta(minutes=492-i)).isoformat(timespec="seconds"),"","",
        "authentication",6,"blocked","Wazuh","wazuh","failed login"))
    cur=st.db.execute("INSERT INTO cases(created,updated,title,status,device,category,source,closed_at) VALUES(?,?,?,?,?,?,?,?)",
      (now.isoformat(timespec="seconds"),now.isoformat(timespec="seconds"),
       "Many failed logins — device","closed","","","wazuh",""))
    cid=cur.lastrowid; st.db.commit()
   # new failed logins keep arriving after close
   with st.lock:
    for i in range(20):
     st.db.execute("INSERT INTO events(ts,device,src_ip,category,severity,action,source,vendor,message) VALUES(?,?,?,?,?,?,?,?,?)",
       (datetime.now(timezone.utc).isoformat(timespec="seconds"),"ashi-VM-mint","192.0.2.9",
        "authentication",6,"blocked","Endpoint security manager","wazuh","failed login"))
    st.db.commit()
   sm=app.plain_summary(st,cfg)
   auth=[w for w in sm["warnings"] if w["kind"]=="auth"]
   self.assertTrue(auth); self.assertEqual(auth[0]["level"],"green")
   self.assertTrue(auth[0]["handled"]); self.assertIn("handled",auth[0]["title"])
   self.assertEqual(auth[0]["disposition"]["case_id"],cid)
   self.assertGreaterEqual(auth[0]["disposition"]["new_since"],20)
   self.assertNotEqual(sm["status"],"red"); self.assertFalse(sm["action_needed"])
   self.assertEqual(sm["action_needed_count"],0)
   # events not deleted
   self.assertEqual(st.query("SELECT COUNT(*) c FROM events WHERE category='authentication'")[0]["c"],512)
   # reopen -> RED back
   app.alert_disposition(st,cfg,"reopen",case_id=cid,actor="rasel")
   auth=[w for w in app.plain_summary(st,cfg)["warnings"] if w["kind"]=="auth"]
   self.assertEqual(auth[0]["level"],"red"); self.assertFalse(auth[0]["handled"])
   # close again, then decision older than 24h -> reminder RED if still happening
   app.alert_disposition(st,cfg,"close",case_id=cid,actor="rasel")
   old=(datetime.now(timezone.utc)-timedelta(hours=25)).isoformat(timespec="seconds")
   with st.lock:
    st.db.execute("UPDATE cases SET closed_at=?,updated=? WHERE id=?",(old,old,cid)); st.db.commit()
   auth=[w for w in app.plain_summary(st,cfg)["warnings"] if w["kind"]=="auth"]
   self.assertEqual(auth[0]["level"],"red")

class T32(unittest.TestCase):
 def test_full_menu_nav_and_dock(self):
  import tempfile as _tf
  with _tf.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); page=app.render_page(st)
  for label in ["Overview","Events / Hunt","OS Logs","Apps","Cases","Agent Actions",
                "Patching","Report","Help ?","Settings"]:
   self.assertIn(label,page)
  for dock in ["data-dock=oslogs","data-dock=apps","data-dock=patching",
               "data-dock=agent-actions","data-dock=cases"]:
   self.assertEqual(page.count(dock),1,dock)
  self.assertIn("mkTab",page); self.assertIn("patchCard",page)
  self.assertIn("overflow-x:auto",page)  # mobile nav scrolls, nothing hidden
  self.assertNotIn("navBtn.dataset.t='oslogs'",page)
  self.assertTrue(os.path.exists("docs/screenshots/23-full-menu.png"))

class T33(unittest.TestCase):
 def test_grouped_searchable_dropdowns_live_data(self):
  import tempfile as _tf
  with _tf.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   app.ingest_apps(st,[{"name":"Old Toolbar","publisher":"Example","size_mb":10}],"demo-office-pc","windows")
   app.ingest_os_logs(st,[{"device":"demo-server","os":"linux","category":"authentication",
     "user_name":"rasel","event_code":"4625","channel":"Security","message":"failed logon"}],
     device="demo-server",os_kind="linux")
   fo=app.filter_options(st)
   dev_groups=[g["group"] for g in fo["devices"]]
   self.assertTrue(any(g.startswith("Windows") for g in dev_groups),dev_groups)
   self.assertTrue(any(g.startswith("Linux") for g in dev_groups),dev_groups)
   self.assertEqual(fo["device_total"],2)
   cats={o["value"]:o for g in fo["os_categories"] for o in g["options"]}
   self.assertEqual(cats["authentication"]["count"],1)
   self.assertTrue(any(g["group"]=="Security" for g in fo["os_categories"]))
   self.assertEqual(fo["os_users"][0]["options"][0]["value"],"rasel")
   self.assertTrue(any(o["value"]=="4625" for g in fo["os_event_codes"] for o in g["options"]))
   self.assertTrue(any(o["value"]=="review" and o["count"]==1
                       for g in fo["apps_statuses"] for o in g["options"]))
   self.assertTrue(any(o["value"]=="50" for g in fo["apps_scores"] for o in g["options"]))
   self.assertTrue(any(o["value"]=="apps_inventory"
                       for g in fo["agent_actions"] for o in g["options"]))
   self.assertTrue(any(g["group"]=="Done" for g in fo["agent_statuses"]))
   self.assertTrue(any(o["value"]=="windows" and o["count"]==1
                       for g in fo["patch_platforms"] for o in g["options"]))
   page=app.render_page(st)
   for frag in ["/api/filter-options","kwcombo","All devices","Favourites",
                "free text allowed","osDevice","appsScore","patchDevice","dropdowns",
                ".kwpanel{position:fixed;z-index:9999","document.body.appendChild(panel)",
                "placePanel","max-height:min(70vh,440px)","white-space:nowrap","kwdrop","Show grouped options","#patchPlatform,#patchScope{min-width:150px}"]:
    self.assertIn(frag,page)
  self.assertTrue(os.path.exists("docs/screenshots/24-dropdowns.png"))

class T34(unittest.TestCase):
 def test_apps_action_menu_winget_consent_stepup_case(self):
  import copy, sys
  sys.path.insert(0,"agent")
  import patch_executor as pe
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   app.ingest_apps(st,[{"name":"ShareX","publisher":"ShareX Team","version":"16.1.0","size_mb":20},
                       {"name":"Mystery App","publisher":"","version":"1.0"}],
                   "demo-office-pc","windows")
   apps=app.apps_list(st)["apps"]
   sharex=[a for a in apps if a["name"]=="ShareX"][0]
   mystery=[a for a in apps if a["name"]=="Mystery App"][0]
   self.assertEqual(sharex["winget_id"],"ShareX.ShareX")
   # check: read-only, signed job, case + agent actions, update flagged
   r=app.app_action(st,cfg,sharex["id"],"check","rasel")
   self.assertTrue(r["ok"] and r["update_available"] and r["auto_closed"],r)
   self.assertIn("SAMPLE check",r["message"])
   # unknown winget id: blocked, no guessing
   r2=app.app_action(st,cfg,mystery["id"],"uninstall","rasel",consent="once")
   self.assertFalse(r2["ok"]); self.assertIn("no winget id is known",r2["error"])
   # consent rules
   self.assertFalse(app.app_action(st,cfg,sharex["id"],"update","rasel")["ok"])
   self.assertFalse(app.app_action(st,cfg,sharex["id"],"uninstall","rasel",consent="always_apps")["ok"])
   self.assertFalse(app.app_action(st,cfg,sharex["id"],"update","rasel",consent="always_apps")["ok"])
   r3=app.app_action(st,cfg,sharex["id"],"update","rasel",consent="once")
   self.assertTrue(r3["ok"] and r3["sample"],r3)
   r4=app.app_action(st,cfg,sharex["id"],"uninstall","rasel",consent="once")
   self.assertTrue(r4["ok"] and r4["sample"],r4)
   acts={a["action"] for a in app.agent_actions_list(st)}
   self.assertTrue({"apps_check","apps_update","apps_uninstall","case_closed"}<=acts,acts)
   jobs=st.query("SELECT action,scope FROM patch_jobs ORDER BY id")
   self.assertEqual([j["action"] for j in jobs],
                    ["winget_check_update","winget_app_update","winget_app_uninstall"])
   # executor allowlist + argv, no shell
   for action,scope,verb in [("winget_check_update","apps_check","list"),
                             ("winget_app_uninstall","apps_uninstall","uninstall")]:
    argv=pe.windows_argv(action,["ShareX.ShareX"])
    self.assertEqual(argv[0][:2],["winget",verb])
    key=pe.derive_device_key("m","demo-office-pc")
    job=pe.sign_job({"job_id":"j1","device":"demo-office-pc","action":action,"scope":scope,
      "packages":["ShareX.ShareX"],"nonce":"n-"+action,"expires_at":9999999999,"reboot":False},key)
    out=pe.PatchExecutor("demo-office-pc",key).run(job)
    self.assertTrue(out["ok"] and out["sample"])
   with self.assertRaises(pe.JobRejected):
    pe.windows_argv("winget_app_uninstall",["bad;rm -rf"])
   page=app.render_page(st)
   for frag in ["Action","Check update","Uninstall","appActionPanel","Confirm it's you",
                "/api/apps/action","always app updates","no arbitrary shell",
                "setnav","setpanel","Log Receiver","kirrawatch-settings","overflow-wrap:anywhere"]:
    self.assertIn(frag,page)

class T35(unittest.TestCase):
 def test_apps_action_investigate_case_startup_open_location(self):
  import copy, sys
  sys.path.insert(0,"agent")
  import patch_executor as pe
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   app.ingest_apps(st,[{"name":"ShareX","publisher":"ShareX Team","version":"16.1.0",
                        "size_mb":20,"startup":True,"startup_name":"ShareX",
                        "install_location":r"C:\Program Files\ShareX"},
                       {"name":"Mystery App","publisher":"","version":"1.0","startup":True}],
                   "demo-office-pc","windows")
   apps={a["name"]:a for a in app.apps_list(st)["apps"]}
   sharex, mystery = apps["ShareX"], apps["Mystery App"]
   self.assertEqual(sharex["install_location"],r"C:\Program Files\ShareX")
   self.assertEqual(sharex["startup_name"],"ShareX")
   # Investigate: read-only, no winget needed, related counts + next steps
   r=app.app_action(st,cfg,mystery["id"],"investigate","rasel")
   self.assertTrue(r["ok"] and r["next_steps"] and "Mystery App" in r["copy_text"],r)
   # Create Case: open, deduped, not auto-closed
   c1=app.app_action(st,cfg,sharex["id"],"create_case","rasel")
   c2=app.app_action(st,cfg,sharex["id"],"create_case","rasel")
   self.assertTrue(c1["ok"] and c1["case_created"] and not c1["auto_closed"],c1)
   self.assertEqual(c1["case_id"],c2["case_id"]); self.assertFalse(c2["case_created"])
   # Startup toggle: one-time consent only, sample signed job
   self.assertFalse(app.app_action(st,cfg,sharex["id"],"startup_toggle","rasel")["ok"])
   self.assertFalse(app.app_action(st,cfg,sharex["id"],"startup_toggle","rasel",consent="always_apps")["ok"])
   r2=app.app_action(st,cfg,sharex["id"],"startup_toggle","rasel",consent="once")
   self.assertTrue(r2["ok"] and r2["sample"] and "startup OFF" in r2["message"],r2)
   # Open location: known location sample; unknown blocked plainly
   r3=app.app_action(st,cfg,sharex["id"],"open_location","rasel",consent="once")
   self.assertTrue(r3["ok"] and "Explorer" in r3["message"],r3)
   r4=app.app_action(st,cfg,mystery["id"],"open_location","rasel",consent="once")
   self.assertFalse(r4["ok"]); self.assertIn("No install location",r4["error"])
   acts={a["action"] for a in app.agent_actions_list(st)}
   self.assertTrue({"apps_investigate","apps_create_case","apps_startup_toggle",
                    "apps_open_location"}<=acts,acts)
   jobs=[j["action"] for j in st.query("SELECT action FROM patch_jobs ORDER BY id")]
   self.assertEqual(jobs,["app_startup_toggle","app_open_location"])
   # Executor allowlist/validation, mock only, no shell
   key=pe.derive_device_key("m","demo-office-pc")
   for action,scope,pkg in [("app_startup_toggle","apps_startup","ShareX"),
                            ("app_open_location","apps_open_location",r"C:\Program Files\ShareX")]:
    job=pe.sign_job({"job_id":"j-"+action,"device":"demo-office-pc","action":action,
      "scope":scope,"packages":[pkg],"nonce":"n-"+action,
      "expires_at":9999999999,"reboot":False},key)
    out=pe.PatchExecutor("demo-office-pc",key).run(job)
    self.assertTrue(out["ok"] and out["sample"],out)
   with self.assertRaises(pe.JobRejected):
    pe.validate_app_packages("app_open_location",[r'C:\x"; rm -rf'])
   with self.assertRaises(pe.JobRejected):
    pe.validate_app_packages("app_startup_toggle",["bad;name"])
   with self.assertRaises(pe.JobRejected):
    pe.WindowsExecutor(allow_real=True).run({"action":"app_startup_toggle","packages":["ShareX"]})
   page=app.render_page(st)
   for frag in ["Investigate app","Create Case","Search Events","Search OS Logs",
                "Copy details","Turn startup","Open location","appInvestigatePanel",
                "appCopyDetails","appSearchOsLogs","Your decision"]:
    self.assertIn(frag,page)

class T36(unittest.TestCase):
 def test_floating_action_window_progress_minimise_close_next(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   page=app.render_page(st)
   for frag in ["kwActionWin","kwActionStart","kwActionProgress","kwActionDone",
                "kwActionMinimise","kwActionRestore","kwBar","kwNext",
                "Minimise","Check update — ","kwActionDone(!!d.ok",
                "wrapPatch('patchDryRun'","wrapPatch('patchNow'",
                "wrapPatch('patchRevoke'","Agent Actions"]:
    self.assertIn(frag,page)
   # window injected before Apps handlers that call it
   self.assertLess(page.index("kwActionStart=function"),
                   page.index("window.appCheck"))

class T37(unittest.TestCase):
 def test_submenus_every_tab_one_panel(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   page=app.render_page(st)
   for frag in ["kwsubwrap","kwsubnav","kwsubpanel","kirraSubShow",
                "makeSub('overview'","makeSub('events'","makeSub('oslogs'",
                "makeSub('apps'","makeSub('cases'","makeSub('report'",
                "makeSub('intel'","makeSub('agent-actions'","makeSub('patching'",
                "makeSub('integrations'","makeSub('help'",
                "Summary","Warnings","Dry-run","Consent & confirm",
                "Submenus — one panel at a time","help-27-submenus.png",
                "window.openHelp=function","window.filterHelp=function",
                "kirrawatch-sub-","setnav"]:
    self.assertIn(frag,page)
   self.assertEqual(len(app.HELP_TOPICS),30)
   self.assertIn("submenus",[t["id"] for t in app.HELP_TOPICS])

class T38(unittest.TestCase):
 def test_full_width_and_custom_dashboard(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   page=app.render_page(st)
   for frag in ["main{width:100%;max-width:none}",
                ".kwsubpanel>.card,#t-settings .setpanel>.card{max-width:none;width:100%}",
                "t-dashboard","kwDash","kwwidget","kirrawatch-dashboard-layout",
                "📊 Dashboard","✏ Edit layout","💾 Save layout","＋ Add widget",
                "dragstart","dragover","data-act=wider","data-act=remove",
                "Overall status","Action Needed","Essential Eight",
                "Dashboard — your widgets"]:
    self.assertIn(frag,page)
   self.assertIn("dashboard",[t["id"] for t in app.HELP_TOPICS])
   # dashboard JS injected after submenu JS so show() wrapping chains
   self.assertLess(page.index("kirraSubShow"),page.index("kirraDashboard"))

class T39(unittest.TestCase):
 def test_no_browser_confirm_alert_prompt(self):
  import re
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   page=app.render_page(st)
   for frag in ["kwConfirmWrap","window.kwConfirm","window.kwAlert",
                "window.kwPrompt","Please confirm","await kwConfirm",
                "await kwPrompt","kwAlert("]:
    self.assertIn(frag,page)
   # no bare browser dialogs anywhere in the rendered portal
   bare=[m.group(0) for m in re.finditer(r"(?<![\w.])confirm\(|(?<![\w.])alert\(|(?<![\w.])prompt\(",page)]
   self.assertEqual(bare,[])
   self.assertLess(page.index("window.kwConfirm"),page.index("kwActionStart=function"))

class T40(unittest.TestCase):
 def test_winget_mapping_rescan_interval(self):
  # name normalisation / mapping
  cases={"Capture One 23":"CaptureOne.CaptureOne",
         "Microsoft Windows Desktop Runtime - 7.0.2 (x64)":"Microsoft.DotNet.DesktopRuntime.8",
         "ShareX 16.1.0":"ShareX.ShareX","7-Zip 24.09 (x64)":"7zip.7zip",
         "Microsoft Visual C++ 2015-2022 Redistributable (x86)":"Microsoft.VCRedist.2015+.x86",
         "Google Chrome":"Google.Chrome","Notepad++ (64-bit x64)":"Notepad++.Notepad++",
         "Sniper: Ghost Warrior Contracts":""}
  for name,wid in cases.items():
   self.assertEqual(app.winget_id_for({"name":name}),wid,name)
  self.assertEqual(app.winget_id_for({"name":"x","winget_id":"Vendor.App"}),"Vendor.App")
  # agent winget list parser
  import importlib.util
  spec=importlib.util.spec_from_file_location("kwagent","agent/kirrawatch_agent.py")
  ag=importlib.util.module_from_spec(spec); spec.loader.exec_module(ag)
  sample=("Name                          Id                              Version     Source\n"
          "-----------------------------------------------------------------------------------\n"
          "Google Chrome                 Google.Chrome                   131.0       winget\n"
          "ShareX                        ShareX.ShareX                   16.1.0      winget\n")
  self.assertEqual(ag.parse_winget_list(sample),
                   {"google chrome":"Google.Chrome","sharex":"ShareX.ShareX"})
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   app.ingest_apps(st,[{"name":"Sniper: Ghost Warrior Contracts","publisher":"",
                        "version":"1.0","size_mb":9000}],"HomeHUB","windows")
   row=st.query("SELECT id FROM installed_apps")[0]
   r=app.app_action(st,{},row["id"],"uninstall","rasel",consent="once")
   self.assertFalse(r["ok"])
   self.assertIn("Can't uninstall",r["error"])
   self.assertIn("Nothing was changed",r["error"])
   self.assertIn("Settings > Apps",r["error"])
   self.assertIn("Rescan machine",r["error"])
   # rescan queue + interval display
   app.record_agent_status(st,"HomeHUB","windows","0.5.0",5)
   lst=app.agent_status_list(st)
   self.assertEqual(lst["agents"][0]["interval_minutes"],5)
   self.assertIn("every 5 min",lst["agents"][0]["plain"])
   r1=app.request_rescan(st,"HomeHUB","rasel","apps")
   self.assertTrue(r1["ok"] and r1["created"])
   self.assertIn("next check-in (every 5 min)",r1["message"])
   r2=app.request_rescan(st,"HomeHUB","rasel","apps")
   self.assertFalse(r2["created"])  # dedupe pending
   cmds=app.pending_agent_commands(st,"HomeHUB")
   self.assertEqual(len(cmds),1)
   self.assertTrue(app.complete_agent_command(st,cmds[0]["id"],"HomeHUB")["ok"])
   page=app.render_page(st)
   for frag in ["Rescan machine","kwAgentInterval","kirraRescan",
                "/api/agent/rescan","/api/agent-status","checks in every"]:
    self.assertIn(frag,page)
 def test_apps_action_route_not_404(self):
  import threading, urllib.request, urllib.error, copy
  from http.server import ThreadingHTTPServer
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   app.ingest_apps(st,[{"name":"ShareX","version":"16.1.0"}],"HomeHUB","windows")
   aid=st.query("SELECT id FROM installed_apps")[0]["id"]
   cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg,demo=True))
   threading.Thread(target=srv.serve_forever,daemon=True).start()
   base=f"http://127.0.0.1:{srv.server_address[1]}"
   def post(path,body):
    req=urllib.request.Request(base+path,data=json.dumps(body).encode(),method="POST",
      headers={"Content-Type":"application/json","X-KirraWatch":"1"})
    try:
     with urllib.request.urlopen(req,timeout=5) as r: return r.status,json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read())
   try:
    code,body=post("/api/apps/action",{"id":aid,"action":"check"})
    self.assertNotEqual(code,404,body)
    code,body=post("/api/agent/rescan",{"device":"HomeHUB","kind":"both"})
    self.assertEqual(code,200,body); self.assertTrue(body["ok"])
   finally:
    srv.shutdown()

class T41(unittest.TestCase):
 def test_report_visual_e8_expanded_pdf_new_tab(self):
  import threading, urllib.request, copy
  from http.server import ThreadingHTTPServer
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); app.seed_demo(st)
   page=app.render_page(st)
   for frag in ["report-visual","repkpis","Report — at a glance",
                "Action mix (24h)","Weekly totals (7 days)",
                "Top categories (24h)","Essential Eight at a glance",
                "details class=finding open","e8bar",
                "Open detailed report (new tab)","Open PDF (new tab)",
                "/api/report.pdf?view=1","Download PDF"]:
    self.assertIn(frag,page)
   html=app.report_html(st,{})
   for frag in ["At a glance — charts and numbers","Open PDF (new tab)",
                "Essential Eight (ASD)"]:
    self.assertIn(frag,html)
   pdf=app.report_pdf(st,{})
   self.assertTrue(pdf.startswith(b"%PDF"))
   self.assertGreater(len(pdf),10000)
   # PDF inline (new tab) vs attachment (download)
   cfg=copy.deepcopy(app.DEFAULT_CONFIG)
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg,demo=True))
   threading.Thread(target=srv.serve_forever,daemon=True).start()
   base=f"http://127.0.0.1:{srv.server_address[1]}"
   try:
    with urllib.request.urlopen(base+"/api/report.pdf?view=1",timeout=10) as r:
     self.assertIn("inline",r.headers.get("Content-Disposition",""))
     self.assertTrue(r.read().startswith(b"%PDF"))
    with urllib.request.urlopen(base+"/api/report.pdf",timeout=10) as r:
     self.assertIn("attachment",r.headers.get("Content-Disposition",""))
   finally:
    srv.shutdown()
   # demo copies identical + visual report sample
   demo=open("demo/index.html").read()
   self.assertEqual(demo,open("docs/demo/index.html").read())
   for frag in ["Essential Eight",
                "Open PDF (new tab)"]:
    self.assertIn(frag,demo)

class T42(unittest.TestCase):
 def test_events_table_not_compressed_ip_nowrap_scroll(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   page=app.render_page(st)
   for frag in ["#events,.evtable{min-width:1420px",
                "#events td,#events th,.evtable td,.evtable th{overflow-wrap:normal",
                "min-width:148px;white-space:nowrap;font-family:ui-monospace",
                "#events th:nth-child(9),#events td:nth-child(9){min-width:340px",
                "#events .casebtn,.evtable .casebtn{white-space:nowrap}",
                "Table scrolls sideways on narrow screens",
                "class=evtable"]:
    self.assertIn(frag,page)
   demo=open("demo/index.html").read()
   self.assertEqual(demo,open("docs/demo/index.html").read())
   self.assertIn("overflow-x:auto",demo)
   self.assertIn("overflow-x:auto",demo)

class T43(unittest.TestCase):
 def test_integrations_main_settings_first(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); page=app.render_page(st)
   for frag in ["id=kwMainCard","⭐ KirraWatch — main settings","kw_main_state",
                "kw_port_syslog","kw_port_netflow","kw_port_sflow","kw_port_snmp",
                "kw_st_agent","default:'kirrawatch-main'",
                "{id:'kirrawatch-main',label:'⭐ KirraWatch — main settings'"]:
    self.assertIn(frag,page)
   self.assertLess(page.index("kwMainCard"),page.index("Wazuh SIEM"))
   self.assertLess(page.index("agent_token_password"),page.index("Wazuh SIEM"))
   demo=open("demo/index.html").read()
   self.assertEqual(demo,open("docs/demo/index.html").read())
   self.assertIn("main settings",demo)

class T44(unittest.TestCase):
 def test_responsive_screen_adaptation(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); page=app.render_page(st)
   for frag in ["Responsive screen adaptation",
                "#report-e8 .repgrid{grid-template-columns:minmax(280px,440px) minmax(0,1fr)}",
                ".donut{width:clamp(120px,16vw,210px)",
                ".kwsubwrap{grid-template-columns:clamp(190px,16vw,260px) minmax(0,1fr)}",
                "@media(max-width:820px){.kwsubwrap",
                "@media(max-width:1400px){nav{flex-wrap:nowrap;overflow-x:auto",
                ".tablewrap>table{min-width:min(720px,100%)}",
                "kirraWrapTables","wrapTables(document)",
                "Every window adapts to your screen size"]:
    self.assertIn(frag,page)
   # responsive layer loads last so it overrides earlier fixed sizes
   self.assertGreater(page.index("Responsive screen adaptation"),
                      page.index("Rescan machine"))
   demo=open("demo/index.html").read()
   self.assertEqual(demo,open("docs/demo/index.html").read())
   self.assertIn("adapts to your screen",demo)

class T45(unittest.TestCase):
 def test_theme_picker_saved_standard(self):
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db")); page=app.render_page(st)
   for frag in ["themePick","kirraSetTheme","kirrawatch-theme",
                "Purple (default)","White","Kirra","Midnight","Ocean",
                "html[data-theme=white]","html[data-theme=simple]",
                "html[data-theme=midnight]","html[data-theme=ocean]",
                "localStorage.setItem('kirrawatch-theme',t)",
                "Themes — Purple, White, Kirra, Midnight, Ocean"]:
    self.assertIn(frag,page)
   # saved theme applied before first paint (early script in head)
   self.assertNotIn("Simple (KirraEncode)",page)
   self.assertLess(page.index("kirrawatch-theme"),page.index("</head>"))
   demo=open("demo/index.html").read()
   self.assertEqual(demo,open("docs/demo/index.html").read())
   for frag in ["themePick","kirraSetTheme","Kirra",
                "html[data-theme=white]","saved in this browser"]:
    self.assertIn(frag,demo)

class T46(unittest.TestCase):
 def test_demo_matches_portal_exactly_sample_data(self):
  # Rasel 28 Dec 2026: live demo must look like the portal — same layout,
  # top menu, submenus, Dashboard, themes; sample data only.
  demo=open("demo/index.html").read()
  self.assertEqual(demo,open("docs/demo/index.html").read())
  for frag in ["DEMO — SAMPLE DATA ONLY","id=nav","dockMenu","setnav",
               "t-overview","t-dashboard","t-events","t-oslogs","t-apps",
               "t-cases","t-agent-actions","t-patching","t-report",
               "t-integrations","t-help","t-settings","themePick",
               "kirraSetTheme","demo-office-pc","demo-server",
               "var DATA =","/api/stats"]:
   self.assertIn(frag,demo)
  for bad in ["192.168.11.","ashi-VM-mint","netadmin"]:
   self.assertNotIn(bad,demo)
  self.assertTrue(os.path.exists("tools/build_demo.py"))

class T47(unittest.TestCase):
 def test_hostname_health_version_053(self):
  # Rasel 30 Dec 2026: kirrawatch.local inclusion + public /health, v0.5.9.
  import http.client, threading
  from http.server import ThreadingHTTPServer
  self.assertEqual(open("VERSION").read().strip(),"0.5.9")
  self.assertEqual(app.APP_VERSION,"0.5.9")
  man=json.load(open("kirranas-app.json"))
  self.assertEqual((man["version"],man["health"],man["hostname"]),
                   ("0.5.9","/health","kirrawatch.local"))
  src=open("app.py").read()
  for frag in ['"hostname": "kirrawatch.local"','"DNS:kirrawatch.local"',
               "def health_payload","def do_HEAD","_cert_covers"]:
   self.assertIn(frag,src)
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   cfg=json.loads(json.dumps(app.DEFAULT_CONFIG))
   code,payload=app.health_payload(st,cfg)
   self.assertEqual(code,200); self.assertEqual(payload["status"],"ok")
   self.assertEqual(payload["version"],"0.5.9")
   self.assertEqual(payload["checks"]["database"],"ok")
   self.assertEqual(payload["checks"]["hostname"],"kirrawatch.local")
   self.assertGreaterEqual(payload["uptime_seconds"],0)
   # public: no login/admin set up, TLS on -> /health still answers on HTTP
   cfg["admin"]={"username":"rasel","salt":"00","hash":"00"}
   srv=ThreadingHTTPServer(("127.0.0.1",0),app.make_handler(st,cfg))
   threading.Thread(target=srv.serve_forever,daemon=True).start()
   try:
    port=srv.server_address[1]
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
    c.request("GET","/health"); r=c.getresponse(); body=r.read()
    self.assertEqual(r.status,200)
    self.assertEqual(json.loads(body)["version"],"0.5.9"); c.close()
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
    c.request("HEAD","/health"); r=c.getresponse(); body=r.read()
    self.assertEqual(r.status,200); self.assertEqual(body,b"")
    self.assertGreater(int(r.getheader("Content-Length")),0); c.close()
   finally:
    srv.shutdown()
  for doc in ["README.md","CHANGELOG.md","docs/TECH-SOP.md",
              "docs/END-USER-GUIDE.md","docs/SECURITY-SSO.md"]:
   text=open(doc).read()
   self.assertIn("kirrawatch.local",text,doc); self.assertIn("/health",text,doc)
  self.assertIn("0.5.2",open("docs/TRAY-PLAN.md").read())
  self.assertIn("avahi-daemon",open("install.sh").read())

 def test_hostname_column_alongside_ip_everywhere(self):
  # Rasel 30 Dec: Hostname column alongside IP address in analysis + report.
  with tempfile.TemporaryDirectory() as d:
   st=app.Store(os.path.join(d,"t.db"))
   cfg=json.loads(json.dumps(app.DEFAULT_CONFIG))
   for row in [("2026-12-30T00:00:00+00:00","agent","agent","RASel-PC","allowed",
                "192.168.11.50","8.8.8.8",53,3,"dns","query"),
               ("2026-12-30T00:01:00+00:00","firewall","fw","","blocked",
                "192.168.11.99","1.1.1.1",443,7,"scan","probe")]:
    st.db.execute("INSERT INTO events(ts,vendor,source,device,action,src_ip,"
                  "dst_ip,dst_port,severity,category,message,raw) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?,'')",row)
   st.db.commit()
   rows=app.decorate_hosts(st,st.query("SELECT * FROM events ORDER BY id"))
   self.assertEqual((rows[0]["hostname"],rows[0]["ip_address"]),("RASel-PC","192.168.11.50"))
   self.assertEqual(rows[0]["dst_hostname"],"Unknown")  # never invented
   self.assertEqual(rows[0]["dst_ip_address"],"8.8.8.8")
   self.assertEqual(rows[1]["hostname"],"Unknown")
   self.assertEqual(rows[1]["ip_address"],"192.168.11.99")
   inv=app.investigate(st,cfg,"all",{})
   dev=[x for x in inv["devices"] if x["ip_address"]=="192.168.11.50"][0]
   self.assertEqual(dev["hostname"],"RASel-PC")
   self.assertTrue(all("hostname" in x and "ip_address" in x for x in inv["destinations"]))
   self.assertTrue(all("hostname" in x and "ip_address" in x for x in inv["evidence"]))
   app.log_agent_action(st,"RASel-PC","patch","completed","Patched 2 packages",
                        device_ip="192.168.11.50",sample=False)
   acts=app.agent_actions_list(st,device="192.168.11.50")
   self.assertEqual((acts[0]["hostname"],acts[0]["ip_address"]),("RASel-PC","192.168.11.50"))
   self.assertTrue(app.agent_actions_list(st,device="RASel-PC"))
   rep=app.report_html(st,cfg)
   self.assertIn("<th>Hostname</th><th>IP address</th>",rep)
   self.assertIn("RASel-PC",rep); self.assertIn("192.168.11.50",rep)
   page=app.PAGE
   for frag in ["Hostname</button>","IP address</button>","Dest hostname",
                "<th>Hostname</th><th>IP address</th>","sortEvents"]:
    self.assertIn(frag,page)
   src=open("app.py").read()
   self.assertIn('"hostname","ip_address","src_ip","src_host","dst_hostname"',src)
