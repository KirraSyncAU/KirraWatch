import pathlib, unittest
class Alignment(unittest.TestCase):
    def test_alignment_standard(self):
        s=(pathlib.Path(__file__).resolve().parent.parent/"agent/agent_portal.py").read_text()
        self.assertIn("ALIGNMENT STANDARD",s)
        self.assertIn("padding:14px 16px 70px",s)
        self.assertIn("max-width:none",s)
        self.assertIn("justify-content:stretch",s)
if __name__=="__main__": unittest.main()
