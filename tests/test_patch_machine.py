import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app

class PatchMachine(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.store=app.Store(os.path.join(self.tmp.name,"t.db"))
    def tearDown(self): self.tmp.cleanup()
    def test_selected_schedule_queue_status_result_audit(self):
        form={"mode":"selected","patch_pick":[{"id":"Brave.Brave","name":"Brave"}],
              "patch_schedule":{"enabled":True,"frequency":"weekly","day":"Sunday","time":"03:00"}}
        prev=app.patch_machine_preview(form)
        self.assertTrue(prev["ok"],prev); self.assertEqual(prev["policy"]["scope"],"patch")
        self.assertEqual(prev["policy"]["uninstall"],[])
        r=app.queue_patch_machine(self.store,"TEST-PC",form,"rasel")
        self.assertTrue(r["ok"],r); self.assertEqual(r["progress"],10)
        st=app.patch_machine_status(self.store,r["command_id"])
        self.assertEqual(st["status"],"pending"); self.assertEqual(st["selected"][0]["id"],"Brave.Brave")
        cmds=app.pending_agent_commands(self.store,"TEST-PC")
        self.assertEqual(cmds[0]["policy"]["scope"],"patch")
        self.assertIn("Brave.Brave",cmds[0]["script"])
        self.assertIn("KirraRescue-PatchApps",cmds[0]["script"])
        st=app.patch_machine_status(self.store,r["command_id"])
        self.assertEqual(st["progress"],55)
        done=app.complete_agent_command(self.store,r["command_id"],"TEST-PC",
            {"ok":True,"plain":"Patch finished: 1 patched, 0 failed-or-current, 1 total.","patched":1})
        self.assertTrue(done["ok"])
        st=app.patch_machine_status(self.store,r["command_id"])
        self.assertEqual(st["progress"],100); self.assertEqual(st["result"]["status"],"completed")
        rows=app.agent_actions_list(self.store,action="patch_machine")
        self.assertTrue(any(x["status"]=="pending" for x in rows))
        self.assertTrue(any(x["status"]=="completed" for x in rows))
    def test_all_and_validation(self):
        prev=app.patch_machine_preview({"mode":"all"})
        self.assertTrue(prev["ok"]); self.assertTrue(prev["policy"]["patch_apps"])
        self.assertFalse(app.patch_machine_preview({"mode":"selected","patch_pick":[]})["ok"])
        self.assertFalse(app.patch_machine_preview({"mode":"selected","patch_pick":[{"id":"bad id!"}]})["ok"])
        self.assertFalse(app.queue_patch_machine(self.store,"",{"mode":"all"},"x")["ok"])
    def test_failed_result_and_stale_requeue(self):
        r=app.queue_patch_machine(self.store,"TEST-PC",{"mode":"all"},"rasel")
        app.pending_agent_commands(self.store,"TEST-PC")
        st=app.patch_machine_status(self.store,r["command_id"])
        self.assertEqual(st["attempts"],1); self.assertTrue(st["sent_at"])
        # backdate sent >2h -> next heartbeat requeues and redelivers
        with self.store.lock:
            self.store.db.execute("UPDATE agent_commands SET sent_at='2020-01-01T00:00:00+00:00' WHERE id=?",(r["command_id"],)); self.store.db.commit()
        cmds=app.pending_agent_commands(self.store,"TEST-PC")
        self.assertEqual(cmds[0]["id"],r["command_id"])
        done=app.complete_agent_command(self.store,r["command_id"],"TEST-PC",{"ok":False,"plain":"winget failed"})
        self.assertTrue(done["ok"])
        st=app.patch_machine_status(self.store,r["command_id"])
        self.assertEqual(st["status"],"failed"); self.assertEqual(st["progress"],100)
        self.assertEqual(st["result"]["status"],"failed")
        # duplicate completion is a no-op
        self.assertFalse(app.complete_agent_command(self.store,r["command_id"],"TEST-PC",{"ok":True})["ok"])
    def test_ui_markers(self):
        for m in ("Patch machine — send command to agent","pmDevice","Patch selected apps",
                  "Patch ALL apps","Schedule automatic patching","Send patch command to agent",
                  "/api/patch-machine/push","/api/patch-machine/status","pmBar","Recent patch commands"):
            self.assertIn(m,app.PAGE)
        self.assertNotIn("alert(",app.PAGE)
if __name__=="__main__": unittest.main()
