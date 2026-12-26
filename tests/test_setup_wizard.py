import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app
class SetupWizardTests(unittest.TestCase):
    def test_wizard_create_admin_then_login(self):
        import tempfile
        cfg={}
        self.assertTrue(app.setup_state(cfg)["needs_setup"])
        with tempfile.TemporaryDirectory() as td:
            path=str(Path(td)/"config.json")
            self.assertFalse(app.create_own_admin(cfg,path,"rasel","short","short")["ok"])
            self.assertTrue(app.create_own_admin(cfg,path,"rasel","longpassword","longpassword")["ok"])
        self.assertFalse(app.setup_state(cfg)["needs_setup"])
        self.assertTrue(app._check_pw("longpassword",cfg["admin"]))
        self.assertFalse(app._check_pw("wrongpassword",cfg["admin"]))
    def test_pages(self):
        src=Path(app.__file__).read_text()
        for tok in ("/setup","Setup wizard","Continue without login"):
            self.assertIn(tok,src)
if __name__=="__main__": unittest.main()
