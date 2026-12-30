#!/usr/bin/env python3
"""Agent download standard (Rasel, 30 Dec 2026) — KirraWatch.

Integrations -> KirraWatch Agent shows Windows agent EXE/MSI/BuildKit
download with version/hash/steps beside the token. No fake binaries:
a file is downloadable only when the real built file is placed in
the agent-downloads folder, and its SHA-256 is computed from it.
Run: python3 -m unittest discover -s tests -v
"""
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import agent_downloads as ad  # noqa: E402

SRC = (ROOT / "app.py").read_text()


class TestManifestHonesty(unittest.TestCase):
    def test_empty_folder_no_fake_downloads(self):
        with tempfile.TemporaryDirectory() as d:
            m = ad.manifest(d)
        self.assertEqual(m["agent_version"], "0.5.3")
        names = [f["name"] for f in m["files"]]
        self.assertIn("KirraWatchAgent-Setup-0.5.3.exe", names)
        self.assertIn("KirraWatchAgent-0.5.3.msi", names)
        self.assertIn("KirraWatch-BuildKit-0.5.3.zip", names)
        for f in m["files"]:
            self.assertFalse(f["available"], f)
            self.assertIsNone(f["sha256"], f)
            self.assertIsNone(f["download_url"], f)
        self.assertTrue(any("README-BUILD-KIT" in s["url"]
                            for s in m["source_links"]))
        self.assertTrue(any("EXISTING" in s for s in m["steps"]))

    def test_placed_file_gets_real_hash_and_url(self):
        with tempfile.TemporaryDirectory() as d:
            data = b"real-built-agent-bytes"
            (Path(d) / "KirraWatchAgent-Setup-0.5.3.exe").write_bytes(data)
            m = ad.manifest(d)
            exe = [f for f in m["files"] if f["kind"] == "exe"][0]
            self.assertTrue(exe["available"])
            self.assertEqual(exe["size"], len(data))
            self.assertEqual(exe["sha256"],
                             hashlib.sha256(data).hexdigest())
            self.assertEqual(
                exe["download_url"],
                "/api/agent-downloads/KirraWatchAgent-Setup-0.5.3.exe")
            self.assertEqual(
                ad.resolve("KirraWatchAgent-Setup-0.5.3.exe", d).name,
                "KirraWatchAgent-Setup-0.5.3.exe")

    def test_resolve_allowlist_only(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "secret.txt").write_text("x")
            self.assertIsNone(ad.resolve("secret.txt", d))
            self.assertIsNone(ad.resolve("../app.py", d))
            self.assertIsNone(ad.resolve("KirraWatchAgent-0.5.3.msi", d))


class TestPortalPanel(unittest.TestCase):
    def test_panel_and_routes_in_app(self):
        for s in ["Download the Windows agent",
                  "EXE / MSI / BuildKit (v0.5.3)",
                  "id=agent_downloads",
                  "loadAgentDownloads",
                  "/api/agent-downloads",
                  "No EXE/MSI binary is committed to GitHub",
                  "README-BUILD-KIT.md",
                  "X-Checksum-Sha256"]:
            self.assertIn(s, SRC, s)


if __name__ == "__main__":
    unittest.main()
