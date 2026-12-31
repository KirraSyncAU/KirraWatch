import json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))), "agent"))
import agent_portal  # noqa: E402
import kirrawatch_agent as agent  # noqa: E402


class FakeWatch(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps({"status": "ok", "version": "9.9.9"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ok = self.headers.get("X-KirraWatch-Token") == "good-token"
        self.send_response(200 if ok else 401)
        self.end_headers()
        self.wfile.write(b'{"ok":true}' if ok else b'{"error":"bad token"}')


class Configuration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeWatch)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.old_data = agent.DATA_DIR
        agent.DATA_DIR = cls.tmp.name
        agent_portal.JOURNAL = os.path.join(cls.tmp.name, "journal.jsonl")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        agent.DATA_DIR = cls.old_data
        cls.tmp.cleanup()

    def test_page_markers_no_popups(self):
        for m in ("⚙ Configuration", "KirraWatch server connection",
                  "KirraNAS connection", "Agent token", "👁 Show/Hide",
                  "Test Watch connection + token", "Test NAS connection",
                  "Save configuration", "Send heartbeat now",
                  "Open KirraWatch server portal", "Open KirraNAS portal",
                  "⭐ Post-Install", "🩹 Patch Applications",
                  "🗑 Remove Apps", "/api/config/test-watch",
                  "/api/config/test-nas", "/api/config/save"):
            self.assertIn(m, agent_portal.PAGE)
        self.assertNotIn("alert(", agent_portal.PAGE)
        self.assertEqual(agent_portal.VERSION, "0.6.1")

    def test_validate_url(self):
        self.assertEqual(agent_portal.validate_url(
            "https://192.168.11.29:9443/", "x")[0],
            "https://192.168.11.29:9443")
        self.assertTrue(agent_portal.validate_url("192.168.11.29", "x")[1])
        self.assertTrue(agent_portal.validate_url(
            "https://user:pass@host:9443", "x")[1])
        self.assertEqual(agent_portal.validate_url("", "x", False), ("", ""))

    def test_test_watch_token_good_and_bad(self):
        good = agent_portal.test_watch(self.base, "good-token")
        self.assertTrue(good["ok"], good)
        self.assertTrue(good["token_ok"])
        bad = agent_portal.test_watch(self.base, "wrong")
        self.assertFalse(bad["ok"])
        self.assertIn("REJECTED", bad["plain"])
        self.assertNotIn("wrong", bad["plain"])

    def test_test_nas(self):
        r = agent_portal.test_nas(self.base)
        self.assertTrue(r["ok"], r)
        self.assertIn("KirraNAS reachable", r["plain"])

    def test_save_keeps_token_and_never_returns_it(self):
        r = agent_portal.save_config({
            "server": self.base, "nas_url": "https://192.168.11.32:8768",
            "token": "good-token", "interval_minutes": 10,
            "verify_tls": True})
        self.assertTrue(r["ok"], r)
        self.assertTrue(r["token_set"])
        self.assertNotIn("good-token", json.dumps(r))
        # Blank token keeps the saved one.
        r2 = agent_portal.save_config({
            "server": self.base, "nas_url": "", "token": "",
            "interval_minutes": 5, "verify_tls": False})
        self.assertTrue(r2["ok"], r2)
        cfg = agent_portal.cfg_load()
        self.assertEqual(cfg["token"], "good-token")
        self.assertEqual(cfg["nas_url"], "")
        self.assertNotIn("good-token",
                         json.dumps(agent_portal.config_payload()))
        # Bad interval / bad URL refused, config untouched.
        self.assertFalse(agent_portal.save_config(
            {"server": self.base, "interval_minutes": 0})["ok"])
        self.assertFalse(agent_portal.save_config(
            {"server": "not-a-url"})["ok"])
        # Clear token.
        r3 = agent_portal.save_config({
            "server": self.base, "clear_token": True})
        self.assertTrue(r3["ok"], r3)
        self.assertFalse(r3["token_set"])

    def test_tray_labels(self):
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        tray = open(os.path.join(
            base, "agent/windows-installer/KirraWatchAgentTray.ps1")).read()
        for m in ("Open Watch Agent portal (this PC - 127.0.0.1:8782)",
                  "Open KirraWatch server portal",
                  "Configuration - Watch / NAS / token (this PC)",
                  "Post-Install / Patch / Remove Apps (this PC)"):
            self.assertIn(m, tray)


if __name__ == "__main__":
    unittest.main()
