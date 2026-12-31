import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))), "agent"))
import app  # noqa: E402


class PostInstallServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = app.Store(os.path.join(self.tmp.name, "t.db"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_catalogue_preview_queue_pending_complete(self):
        cat = app.postinstall_catalogue(self.store)
        self.assertTrue(cat["allowed_apps"])
        self.assertIn("devices", cat)
        prev = app.postinstall_preview({"install": [
            {"id": "Microsoft.PowerToys", "name": "PowerToys"}],
            "uninstall": [{"name": "Microsoft Edge", "id": "Microsoft.Edge"}]})
        self.assertTrue(prev["steps"])
        self.assertTrue(prev["script_lines"] > 10)
        r = app.queue_postinstall(self.store, "TEST-PC",
                                  {"patch_apps": True}, "rasel")
        self.assertTrue(r["ok"], r)
        cmds = app.pending_agent_commands(self.store, "TEST-PC")
        self.assertEqual(cmds[0]["kind"], "postinstall")
        self.assertEqual(cmds[0]["policy"]["kind"], "kirra-postinstall")
        self.assertIn("winget", cmds[0]["script"].lower())
        done = app.complete_agent_command(
            self.store, r["command_id"], "TEST-PC",
            {"ok": True, "plain": "patched 3 apps"})
        self.assertTrue(done["ok"])
        rows = app.agent_actions_list(self.store, action="postinstall")
        self.assertTrue(any(x["status"] == "completed" for x in rows))

    def test_no_device_refused(self):
        self.assertFalse(app.queue_postinstall(self.store, "", {}, "x")["ok"])

    def test_ui_markers_no_popups(self):
        for m in ("⭐ Post-Install", "loadPostInstall", "/api/postinstall",
                  "piPush", "Preview plan"):
            self.assertIn(m, app.PAGE)
        self.assertNotIn("alert(", app.PAGE)


class AgentPortal(unittest.TestCase):
    def test_portal_page_sop(self):
        import agent_portal
        for m in ("Dashboard", "⭐ Post-Install", "Patch", "Status",
                  "Log Viewer", "Help", "About", "Theme", "taskbar",
                  "dock", "submenu", "skel", "Retry",
                  "Good", "Caution", "Bad", "Info"):
            self.assertIn(m, agent_portal.PAGE)
        self.assertNotIn("alert(", agent_portal.PAGE)
        self.assertEqual(agent_portal.VERSION, "0.6.2")

    def test_agent_postinstall_command_nonwindows(self):
        import kirrawatch_agent as agent
        if os.name == "nt":
            self.skipTest("windows runs script")
        r = agent.run_postinstall_command({"script": "Write-Host hi"})
        self.assertFalse(r["ok"])
        self.assertIn("not Windows", r["plain"])

    def test_tray_opens_local_portal(self):
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        tray = open(os.path.join(
            base, "agent/windows-installer/KirraWatchAgentTray.ps1")).read()
        self.assertIn("127.0.0.1:8782", tray)
        self.assertIn("Open-LocalPortal", tray)
        self.assertIn("Add_DoubleClick({ Open-LocalPortal })", tray)
        # Both portals in the tray menu, labels clear (Rasel 31 Dec):
        # local Watch Agent portal vs KirraWatch server portal.
        self.assertIn(
            "Open Watch Agent portal (this PC - 127.0.0.1:8782)", tray)
        self.assertIn("Open KirraWatch server portal", tray)
        self.assertIn("Start-Process (Get-Portal)", tray)
        # Server label shows the configured address, refreshed on open.
        self.assertIn("Add_Opening", tray)
        self.assertIn(
            '"Open KirraWatch server portal ($(Get-Portal))"', tray)



    def test_patch_remove_tabs_not_blank(self):
        src=open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),"agent","agent_portal.py"),errors="ignore").read()
        # remap patchapps/removeapps BEFORE toggling tabs (blank bug)
        self.assertLess(src.index("window._piScope=id=='patchapps'"),
                        src.index("document.querySelectorAll('.tab')"))
        for m in ["piPatchCard","piPatchList","pi-patchpick","Rescan apps",
                  "Detecting installed apps","piPatchSelect","apps_plain"]:
            self.assertIn(m,src)
if __name__ == "__main__":
    unittest.main()
