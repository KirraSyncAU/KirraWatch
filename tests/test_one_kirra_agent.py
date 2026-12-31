import json, os, sys, tempfile, threading, time, unittest, urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "agent"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent_portal as portal

class OneKirraAgent(unittest.TestCase):
    def test_portal_main_ignores_tray_argv(self):
        # Regression: tray runs exe --config X --portal; portal parser
        # must not exit on unknown args.
        import argparse
        src = open(os.path.join(os.path.dirname(__file__), "..", "agent", "agent_portal.py")).read()
        self.assertIn("parse_known_args(argv)", src)
        agent_src = open(os.path.join(os.path.dirname(__file__), "..", "agent", "kirrawatch_agent.py")).read()
        self.assertIn("agent_portal.main([])", agent_src)
    def test_tray_waits_health_retry_log_no_refused_page(self):
        tray = open(os.path.join(os.path.dirname(__file__), "..", "agent",
                    "windows-installer", "KirraWatchAgentTray.ps1")).read()
        for marker in ("Test-PortalHealth", "portal start attempt",
                       "kirra-agent-portal.log", "did not become healthy",
                       "MessageBox"):
            self.assertIn(marker, tray)
    def test_apps_roles_all_kirra(self):
        ids = [a["id"] for a in portal.apps_payload({})]
        self.assertEqual(ids, ["watch","nas","deploy","rescue","secure","backup","cloud"])
    def test_save_app_own_token_never_returned(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "cfg.json")
            os.environ["KIRRA_AGENT_CONFIG"] = cfg
            try:
                r = portal.save_app({"app":"deploy","url":"http://192.168.11.32:8773","token":"secret-token-xyz","enabled":True})
                self.assertTrue(r["ok"], r)
                self.assertNotIn("secret-token-xyz", json.dumps(r))
                saved = json.load(open(cfg))
                self.assertEqual(saved["apps"]["deploy"]["token"], "secret-token-xyz")
                r2 = portal.save_app({"app":"watch","url":"http://192.168.11.29:8767","token":"watch-tok","enabled":True})
                saved = json.load(open(cfg))
                self.assertEqual(saved["server"], "http://192.168.11.29:8767")
                self.assertEqual(saved["token"], "watch-tok")
            finally:
                os.environ.pop("KIRRA_AGENT_CONFIG", None)
    def test_portal_starts_and_health(self):
        os.environ["KIRRAWATCH_AGENT_PORTAL_PORT"] = "18782"
        t = threading.Thread(target=portal.main, args=(["--port","18782","--config","x","--portal"],), daemon=True)
        t.start()
        for _ in range(40):
            try:
                with urllib.request.urlopen("http://127.0.0.1:18782/health", timeout=2) as r:
                    body = json.loads(r.read())
                self.assertEqual(body["version"], "0.6.0")
                return
            except Exception:
                time.sleep(0.25)
        self.fail("portal did not become healthy")
if __name__ == "__main__":
    unittest.main()
