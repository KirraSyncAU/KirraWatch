#!/usr/bin/env python3
"""Help->About standard (Rasel, 30 Dec 2026) — KirraWatch.
No separate About tab; About card under Help with version/build, GitHub
repo+org, releases/updates, changelog, credit, MIT, contact, issue link,
copy system info (no secrets); header version clicks to it; Windows
server + agent tray About/Copy system info.
Run: python3 -m unittest discover -s tests -v
"""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = (ROOT / "app.py").read_text()


def load():
    spec = importlib.util.spec_from_file_location("kirrawatch_app", ROOT / "app.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class TestHelpAbout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load()
        cls.help = cls.m.help_html()

    def test_about_under_help_with_all_standard_items(self):
        h = self.help
        self.assertIn("id=help-about", h)
        self.assertIn("About KirraWatch", h)
        for s in ["Version", "Build", "Rasel Mahmud", "founder",
                  "Ashi and Arizrah", "MIT", "KirraSyncAU@gmail.com",
                  "github.com/KirraSyncAU/KirraWatch",
                  "github.com/KirraSyncAU/KirraWatch/releases",
                  "CHANGELOG.md", "KirraWatch/issues",
                  "Copy system info", "no passwords, tokens or secrets"]:
            self.assertIn(s, h, s)

    def test_version_click_opens_about(self):
        self.assertIn("id=kirraVersion", self.m.PAGE)
        self.assertIn("openAbout()", self.m.PAGE)
        self.assertIn("v__APP_VERSION__", self.m.PAGE)
        self.assertIn('.replace("__APP_VERSION__",APP_VERSION)', SRC)


if __name__ == "__main__":
    unittest.main()
