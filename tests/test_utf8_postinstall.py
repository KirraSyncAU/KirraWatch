"""Rasel 31 Dec 2026: agent local Post-Install failed on his PC with
'charmap' codec can't encode '\\u26a1' — generated post-install.ps1 was
written with Windows default cp1252 while plan text contains emoji
(⚡ 🎨 🌐). Regression: script write must be UTF-8 (BOM for PS 5.1),
subprocess text must decode utf-8/replace, tray sets PYTHONUTF8."""
import os, sys, tempfile, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "agent"))

def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8", errors="ignore") as f:
        return f.read()

class Utf8PostInstall(unittest.TestCase):
    def test_script_with_emoji_writes_utf8_sig(self):
        import postinstall
        pol = postinstall.build_policy({"customize": {"region": "en-AU"}})
        script = postinstall.script(pol)
        # Simulate Rasel's exact plan summary emoji in the script header.
        script = "# Customise: ⚡ Optimize 0, 🎨 Customize 0, 🌐 Region 3\n" + script
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "post-install.ps1")
            open(path, "w", encoding="utf-8-sig").write(script)
            raw = open(path, "rb").read()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))  # BOM for PS5.1
        self.assertIn("⚡", raw.decode("utf-8-sig"))
        self.assertIn("UTF8Encoding", script)

    def test_agent_writers_use_utf8(self):
        for rel in [("agent", "agent_portal.py"), ("agent", "kirrawatch_agent.py")]:
            src = read(*rel)
            self.assertIn('encoding="utf-8-sig"', src, rel)
            self.assertIn("PYTHONUTF8", src, rel)
            self.assertNotIn('open(path, "w").write(script)', src)
            self.assertNotIn('open(path,"w").write(script)', src)
        tray = read("agent", "windows-installer", "KirraWatchAgentTray.ps1")
        self.assertIn("PYTHONUTF8", tray)

    def test_no_bare_text_subprocess_in_agent(self):
        for rel in [("agent", "agent_portal.py"), ("agent", "kirrawatch_agent.py"),
                    ("postinstall.py",)]:
            src = read(*rel)
            for line in src.splitlines():
                if "text=True" in line:
                    self.assertIn("encoding=", line, f"{rel}: {line.strip()}")

if __name__ == "__main__":
    unittest.main()
