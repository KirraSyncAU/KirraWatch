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
                   ("unifi","UniFi UDM","KIRRA-HPTV",6881,"p2p"))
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
   self.assertIn("UniFi UDM",labels); self.assertIn("NetFlow/IPFIX",labels)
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
   self.assertEqual(by["UniFi UDM"]["data_type"],"Syslog CEF")
   self.assertIn("security diary",by["UniFi UDM"]["meaning"].lower())
   self.assertIn("NetFlow/IPFIX",by["NetFlow/IPFIX"]["data_type"])
   terms={g["term"] for g in s["glossary"]}
   self.assertTrue(any("NetFlow" in t for t in terms)); self.assertTrue(any("CEF"==t for t in terms))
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
   self.assertTrue(pdf.startswith(b"%PDF-1.4")); self.assertIn(b"KirraSyncAU",pdf)
   self.assertGreater(len(pdf),10000)
   self.assertIn('href="/report" target=_blank',app.PAGE)
   self.assertIn('href="/api/report.pdf"',app.PAGE)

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
