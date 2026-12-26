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
