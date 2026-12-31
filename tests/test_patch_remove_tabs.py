import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import postinstall as p
ROOT = pathlib.Path(__file__).resolve().parent.parent
class PatchRemoveTabs(unittest.TestCase):
    def test_dedupe_merges_sources(self):
        apps = p.merge_apps(
            [{"name":"Clipchamp","id":"g","source":"registry","category":"bloat","uninstall":"x"}],
            [{"name":"Clipchamp.Clipchamp","id":"Clipchamp.Clipchamp","source":"appx","category":"bloat"}],
            [{"name":"Microsoft Clipchamp","id":"Clipchamp.Clipchamp","source":"winget","category":"bloat"}],
            [{"name":"Brave","id":"Brave.Brave","source":"winget","category":"browser"}],
            [{"name":"Brave","id":"g2","source":"registry","category":"browser","uninstall":"y"}])
        self.assertEqual(len(apps), 2)
        clip = [a for a in apps if a["name"]=="Clipchamp"][0]
        self.assertEqual(clip["sources"], ["registry","appx","winget"])
        self.assertEqual(clip["winget_id"], "Clipchamp.Clipchamp")
    def test_protected_if_any_source(self):
        apps = p.merge_apps(
            [{"name":"Microsoft Edge","id":"Microsoft.Edge","source":"winget","category":"browser","protected":True}],
            [{"name":"Microsoft.MicrosoftEdge","id":"Microsoft.MicrosoftEdge","source":"appx","category":"browser"}])
        self.assertEqual(len(apps), 1); self.assertTrue(apps[0]["protected"])
    def test_patch_scope_only(self):
        pol = p.build_policy({"scope":"patch","patch_pick":[{"id":"Brave.Brave","name":"Brave"}],
                              "uninstall":[{"name":"X"}],"intune":"enrol","install":[{"id":"Git.Git"}]})
        self.assertEqual(pol["scope"],"patch"); self.assertEqual(pol["uninstall"],[])
        self.assertEqual(pol["install"],[]); self.assertFalse(pol["debloat"].get("enabled"))
        scr = p.script(pol)
        self.assertIn("winget upgrade --id 'Brave.Brave'", scr)
        self.assertNotIn("Uninstall apps", scr); self.assertNotIn("Intune", scr)
    def test_remove_scope_only(self):
        pol = p.build_policy({"scope":"remove","uninstall":[{"name":"Brave","winget_id":"Brave.Brave"}],
                              "patch_apps":True,"intune":"hash"})
        self.assertFalse(pol["patch_apps"]); self.assertEqual(pol["patch_pick"],[])
        scr = p.script(pol)
        self.assertIn("winget uninstall --id 'Brave.Brave'", scr)
        self.assertNotIn("Patch apps", scr); self.assertNotIn("Intune", scr)
    def test_tabs_and_list_view_markers(self):
        src = (ROOT/"app.py").read_text(errors="ignore") + ((ROOT/"agent/agent_portal.py").read_text(errors="ignore") if (ROOT/"agent/agent_portal.py").exists() else "")
        for m in ["Patch Applications","Remove Apps","patchapps","removeapps",
                  "kirra-view","data-view=list","Patch only","Remove only","Install only"]:
            self.assertIn(m, src)
        self.assertNotIn("alert(", src.split("function kirraAlert")[0][-2000:] if "kirraAlert" in src else src[:0])

    def test_install_scope_only_and_watch_server_strips(self):
        pol = p.build_policy({"scope":"install","source":"kirrawatch-policy",
            "install":[{"id":"Git.Git","name":"Git"}],
            "uninstall":[{"name":"Brave"}],"patch_apps":True,
            "debloat":{"enabled":True},"customize":{"optimize":["x"]},
            "kirrasecure":{"enabled":True}})
        self.assertEqual(pol["scope"],"install")
        self.assertEqual([a["id"] for a in pol["install"]],["Git.Git"])
        self.assertEqual(pol["uninstall"],[]); self.assertFalse(pol["patch_apps"])
        self.assertFalse(pol["debloat"].get("enabled"))
        self.assertEqual(pol["customize"],{}); self.assertEqual(pol["kirrasecure"],{})
        scr=p.script(pol)
        self.assertIn("winget install --id 'Git.Git'",scr)
        self.assertNotIn("Uninstall apps",scr); self.assertNotIn("Debloat",scr)
    def test_watch_server_segments_no_debloat_customise_secure(self):
        src=(ROOT/"app.py").read_text(errors="ignore")
        for m in ["piSegInstall","piSegPatch","piSegRemove",
                  "Install only","Patch only","Remove only"]:
            self.assertIn(m,src)
        for gone in ["piDebloat","piCustom","piSecure"]:
            self.assertNotIn(gone,src)
if __name__ == "__main__":
    unittest.main()
