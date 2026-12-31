#!/usr/bin/env python3
"""Windows downloads EXE/MSI only, no BuildKit (Rasel, 30 Dec 2026).

Integrations -> KirraWatch Agent shows the Windows agent AND server
Setup EXE + MSI downloads (four files, nothing else) with
version/size/SHA-256/steps beside the token. No BuildKit, no kit
zip, no checksums-file download. No fake binaries: a file is
downloadable only when the real built EXE/MSI is placed in the
agent-downloads folder, and its size/SHA-256 are computed from it;
otherwise the panel says plainly it is not hosted on this server
yet and tells the admin which exact filename to place there.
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

EXPECTED = [
    "KirraWatchAgent-Setup-0.6.1.exe",
    "KirraWatchAgent-0.6.1.msi",
    "KirraWatchServer-Setup-0.6.1.exe",
    "KirraWatchServer-0.6.1.msi",
]


class TestManifestExeMsiOnly(unittest.TestCase):
    def test_exactly_four_exe_msi_files(self):
        with tempfile.TemporaryDirectory() as d:
            m = ad.manifest(d)
        self.assertEqual(m["version"], "0.6.1")
        self.assertEqual([f["name"] for f in m["files"]], EXPECTED)
        for f in m["files"]:
            self.assertTrue(f["name"].endswith((".exe", ".msi")), f)
            self.assertIn(f["kind"], ("exe", "msi"), f)
            self.assertIn(f["component"], ("agent", "server"), f)
            self.assertFalse(f["available"], f)
            self.assertIsNone(f["size"], f)
            self.assertIsNone(f["sha256"], f)
            self.assertIsNone(f["download_url"], f)
            self.assertIn("Not hosted on this server yet",
                          f["not_hosted_message"])
            self.assertIn(f["name"], f["not_hosted_message"])
        self.assertNotIn("source_links", m)
        blob = str(m).lower()
        self.assertNotIn("buildkit", blob)
        self.assertNotIn(".zip", blob)
        self.assertNotIn("sha256sums", blob)
        self.assertTrue(any("EXISTING" in s for s in m["steps"]))
        self.assertIn("EXE/MSI", m["admin_instructions"])
        self.assertTrue(m["download_folder"])

    def test_placed_files_get_real_size_hash_and_url(self):
        with tempfile.TemporaryDirectory() as d:
            for name in EXPECTED:
                (Path(d) / name).write_bytes(b"bytes-" + name.encode())
            m = ad.manifest(d)
            for f in m["files"]:
                data = b"bytes-" + f["name"].encode()
                self.assertTrue(f["available"], f)
                self.assertEqual(f["size"], len(data))
                self.assertEqual(f["sha256"],
                                 hashlib.sha256(data).hexdigest())
                self.assertEqual(f["download_url"],
                                 "/api/agent-downloads/" + f["name"])
                self.assertIsNone(f["not_hosted_message"])
                self.assertEqual(ad.resolve(f["name"], d).name,
                                 f["name"])

    def test_resolve_allowlist_exe_msi_only(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ["secret.txt", "KirraWatch-BuildKit-0.6.1.zip",
                         "SHA256SUMS.txt", "KirraWatchAgent.exe",
                         "KirraWatchServer.exe"]:
                (Path(d) / name).write_text("x")
                self.assertIsNone(ad.resolve(name, d), name)
            self.assertIsNone(ad.resolve("../app.py", d))
            self.assertIsNone(ad.resolve("KirraWatchAgent-0.6.1.msi", d))


class TestPortalPanel(unittest.TestCase):
    def test_panel_and_routes_in_app(self):
        for s in ["Download KirraWatch for Windows",
                  "Server &amp; Agent EXE / MSI only (v0.6.1)",
                  "EXE and MSI only",
                  "id=agent_downloads",
                  "loadAgentDownloads",
                  "/api/agent-downloads",
                  "not hosted on this server yet",
                  "X-Checksum-Sha256"]:
            self.assertIn(s, SRC, s)

    def test_no_buildkit_download_anywhere_in_app(self):
        for s in ["BuildKit", "build-kit", "Build-All",
                  "SHA256SUMS", ".zip"]:
            self.assertNotIn(s, SRC, s)


if __name__ == "__main__":
    unittest.main()
