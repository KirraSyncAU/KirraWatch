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

class OsLogBatching(unittest.TestCase):
    def test_chunks_223_events_small(self):
        import kirrawatch_agent as agent
        evs=[{"channel":"System","record_id":str(i),"message":"x"*500} for i in range(223)]
        chunks=list(agent._os_chunks(evs))
        self.assertTrue(all(len(c)<=50 for c in chunks))
        self.assertEqual(sum(len(c) for c in chunks),223)
        self.assertGreaterEqual(len(chunks),5)
    def test_partial_progress_and_backoff(self):
        import kirrawatch_agent as agent, unittest.mock as mock
        evs=[{"channel":"System","record_id":str(i),"message":"m"} for i in range(120)]
        calls={"n":0}
        class R:
            def __enter__(self): return self
            def __exit__(self,*a): return False
            def read(self): return b'{"ok":true}'
        def flaky(req,timeout=30,context=None):
            calls["n"]+=1
            if calls["n"]>1: raise ConnectionAbortedError(10053,"aborted")
            return R()
        with tempfile.TemporaryDirectory() as d:
            agent.QUEUE=os.path.join(d,"q.json"); agent.STATE=os.path.join(d,"s.json")
            with mock.patch.object(agent.urllib.request,"urlopen",flaky):
                r=agent.send_os_logs({"server":"http://127.0.0.1:8767","token":"t"},events=evs,_sleep=lambda s:None)
            self.assertEqual(r["sent"],50); self.assertEqual(r["queued"],70)
            self.assertIn("backing off",agent.send_os_logs({"server":"http://x"})["plain"])

class CommandNotify(unittest.TestCase):
    def test_notify_journal_and_tray_poll(self):
        import kirrawatch_agent as agent
        with tempfile.TemporaryDirectory() as d:
            agent.DATA_DIR=d
            row=agent.notify_user("Kirra Agent: Patch started","Patch started, sent by admin. Apps: X.","command_id=1 who=admin")
            self.assertIn("Patch started",row["plain"])
            self.assertTrue(os.path.exists(os.path.join(d,"kirra-agent-notifications.jsonl")))
            self.assertIn("technical",open(os.path.join(d,"kirrawatch-agent-portal-journal.jsonl")).read())
        tray=open(os.path.join(os.path.dirname(__file__),"..","agent","windows-installer","KirraWatchAgentTray.ps1")).read()
        self.assertIn("kirra-agent-notifications.jsonl",tray)
        self.assertIn("Show-Msg $n.title $n.plain",tray)
        src=open(os.path.join(os.path.dirname(__file__),"..","agent","kirrawatch_agent.py")).read()
        for m in ("ToastNotificationManager","reboot_needed","Restart needed","who={_who}"):
            self.assertIn(m,src)
        app=open(os.path.join(os.path.dirname(__file__),"..","app.py")).read()
        for m in ("who_sent","reboot_needed","requested_by FROM agent_commands"):
            self.assertIn(m,app)
