#!/usr/bin/env python3
"""Tray About standard (Rasel, 30 Dec 2026) — KirraWatch Windows trays."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TRAYS = [ROOT / "windows-server/KirraWatchTray.ps1",
         ROOT / "agent/windows-installer/KirraWatchAgentTray.ps1"]


class TestTrayAbout(unittest.TestCase):
    def test_both_trays_have_about_and_copy_sysinfo(self):
        for p in TRAYS:
            t = p.read_text()
            for s in ["Show-About", "Copy-SysInfo", "Copy system info",
                      "Rasel Mahmud", "Ashi and Arizrah", "MIT",
                      "KirraSyncAU@gmail.com",
                      "github.com/KirraSyncAU/KirraWatch/releases",
                      "CHANGELOG.md", "KirraWatch/issues",
                      "no passwords, tokens or secrets"]:
                self.assertIn(s, t, f"{p.name}: {s}")
            self.assertTrue(all(ord(c) < 128 for c in t), f"{p.name} ASCII-only")


if __name__ == "__main__":
    unittest.main()
