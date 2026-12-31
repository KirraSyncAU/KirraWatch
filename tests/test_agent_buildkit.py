"""KirraWatch Agent Windows BuildKit markers (Rasel 31 Dec 2026):
Build-All auto-elevates + auto-installs every missing tool, builds
agent EXE + Setup EXE + MSI + Portable ZIP + Portable EXE (UAC, tray
+ portal, NO login), fail-loud with log. WiX one file/component with
explicit GUIDs. Tray -Open opens portal health-wait."""
import os, re, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WI = os.path.join(ROOT, "agent", "windows-installer")


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8", errors="ignore") as f:
        return f.read()


class AgentBuildKit(unittest.TestCase):
    def test_files_exist(self):
        for name in ("Build-All.cmd", "Build-Portable.ps1",
                     "Build-PortableExe.ps1", "Build-PortableExe.cmd",
                     "KirraWatchAgent.iss", "KirraWatchAgent.wxs",
                     "KirraWatchAgent.spec",
                     "KirraWatchAgent-Portable.spec",
                     "KirraWatchAgent-Portable.manifest",
                     "KirraWatchAgentTray.ps1", "kirrawatch.ico",
                     "kirrawatch.png", "README.md",
                     os.path.join("portable", "Start-KirraWatchAgent.cmd"),
                     os.path.join("portable", "README.txt"),
                     os.path.join("portable", "portable.flag")):
            self.assertTrue(os.path.exists(os.path.join(WI, name)), name)
        for name in ("LICENSE", "VERSION",
                     os.path.join("agent", "portable_exe.py")):
            self.assertTrue(os.path.exists(os.path.join(ROOT, name)), name)

    def test_build_all_auto_installs_and_outputs(self):
        t = read(WI, "Build-All.cmd")
        for needle in ("RunAs", "bootstrap_winget", "Python.Python.3.12",
                       "JRSoftware.InnoSetup", "Microsoft.DotNet.SDK.8",
                       "tool install --global wix", "Git.Git",
                       "Microsoft.VCRedist.2015+.x64", "refresh_path",
                       "Build-PortableExe.ps1", "KirraWatchAgent.iss",
                       "KirraWatchAgent.wxs", "Build-Portable.ps1",
                       "KirraWatchAgent-Setup-0.6.2.exe",
                       "KirraWatchAgent-0.6.2.msi",
                       "KirraWatchAgent-Portable-0.6.2.zip",
                       "KirraWatchAgent-Portable.exe",
                       "SHA256SUMS-0.6.2.txt", "build.log", "pause",
                       "VERSION_MISMATCH"):
            self.assertIn(needle, t)
        self.assertNotIn("KirraRescue", t)

    def test_pyinstaller_specs_and_manifest(self):
        agent = read(WI, "KirraWatchAgent.spec")
        self.assertIn('name="KirraWatchAgent"', agent)
        self.assertIn("uac_admin=False", agent)
        self.assertIn("agent_portal", agent)
        portable = read(WI, "KirraWatchAgent-Portable.spec")
        self.assertIn('name="KirraWatchAgent-Portable"', portable)
        self.assertIn("uac_admin=True", portable)
        self.assertIn("portable_exe.py", portable)
        manifest = read(WI, "KirraWatchAgent-Portable.manifest")
        self.assertIn('level="requireAdministrator"', manifest)
        entry = read(ROOT, "agent", "portable_exe.py")
        for needle in ("8782", "NO login", "KirraWatchAgentTray.ps1",
                       "kirrawatch_agent.main()"):
            self.assertIn(needle, entry)
        ps1 = read(WI, "Build-PortableExe.ps1")
        for needle in ("find_spec('PyInstaller')", "ensurepip",
                       "pip install --upgrade pyinstaller",
                       "pip install --user --upgrade pyinstaller",
                       "KirraWatchAgent.exe",
                       "KirraWatchAgent-Portable.exe", "--version"):
            self.assertIn(needle, ps1)
        # PS5.1 native-stderr trap: never ErrorActionPreference Stop
        self.assertNotIn('$ErrorActionPreference = "Stop"', ps1)

    def test_inno_and_wix(self):
        iss = read(WI, "KirraWatchAgent.iss")
        for needle in ('MyAppVersion "0.6.2"', "build-agent\\KirraWatchAgent.exe",
                       "KirraWatchAgentTray.ps1", "kirrawatch.ico",
                       "schtasks.exe", "KirraWatch Agent", "--loop",
                       "-Open", "commonappdata", "DeleteData",
                       "OutputBaseFilename=KirraWatchAgent-Setup-"):
            self.assertIn(needle, iss)
        wxs = read(WI, "KirraWatchAgent.wxs")
        self.assertIn('Version="0.6.2"', wxs)
        self.assertNotIn('Guid="*"', wxs)
        comps = re.findall(r'<Component Id="([^"]+)" Guid="([^"]+)"', wxs)
        self.assertGreaterEqual(len(comps), 10)
        self.assertEqual(len(comps), len({g for _, g in comps}),
                         "duplicate component GUIDs")
        for cid, _ in comps:
            self.assertIn(f'<ComponentRef Id="{cid}"', wxs)
        # one file per component (WIX0367)
        for block in re.findall(r"<Component .*?</Component>", wxs, re.S):
            self.assertLessEqual(block.count("<File "), 1, block[:120])
        for needle in ("CreateAgentTask", "DeleteAgentTask", "schtasks.exe",
                       "TrayAutostart", "-Open"):
            self.assertIn(needle, wxs)

    def test_tray_open_and_portable_start(self):
        tray = read(WI, "KirraWatchAgentTray.ps1")
        for needle in ("[switch]$Open", "Open-LocalPortal", "127.0.0.1:8782",
                       'Test-PortalHealth',
                       "Open Watch Agent portal (this PC - 127.0.0.1:8782)",
                       "Open KirraWatch server portal",
                       "KirraWatchAgent.exe", "About KirraWatch Agent",
                       "KirraSyncAU@gmail.com"):
            self.assertIn(needle, tray)
        start = read(WI, "portable", "Start-KirraWatchAgent.cmd")
        for needle in ("KirraWatchAgent.exe", "KirraWatchAgentTray.ps1",
                       "8782", "-Open", "NO login"):
            self.assertIn(needle, start)
        for bad in ("reg add", "msiexec", "schtasks /create"):
            self.assertNotIn(bad, start)
        readme = read(WI, "portable", "README.txt")
        for needle in ("Rasel Mahmud", "Ashi and Arizrah", "8782",
                       "KirraWatchAgent-Portable.exe"):
            self.assertIn(needle, readme)

    def test_kit_root_build_all_resolves_license(self):
        # Regression: kit-root Build-All copy must cd into
        # agent\windows-installer so ..\..\LICENSE stays inside kit.
        t = read(WI, "Build-All.cmd")
        self.assertIn(r'agent\windows-installer\KirraWatchAgent.iss', t)
        self.assertIn(r'cd /d "%~dp0agent\windows-installer"', t)
        self.assertLess(t.index("agent\\windows-installer"),
                        t.index("Checking source files"))

    def test_tray_labels_and_upgrade_kills_old_tray(self):
        # Rasel screenshot: old menu only "Open KirraWatch portal".
        # 0.6.2 tray must label both portals + Configuration + version,
        # and installers must kill the old tray process (old menu in
        # memory, mutex blocks new tray) before replacing files.
        tray = read(WI, "KirraWatchAgentTray.ps1")
        for needle in ("Open Watch Agent portal (this PC - 127.0.0.1:8782)",
                       "Open KirraWatch server portal",
                       "Configuration - Watch / NAS / token (this PC)",
                       "KirraWatch Agent v0.6.2",
                       "About KirraWatch Agent"):
            self.assertIn(needle, tray)
        iss = read(WI, "KirraWatchAgent.iss")
        for needle in ("CurStepChanged", "ssInstall",
                       "KirraWatchAgentTray.ps1", "taskkill.exe",
                       "runasoriginaluser"):
            self.assertIn(needle, iss)
        wxs = read(WI, "KirraWatchAgent.wxs")
        for needle in ("KillOldTray", "KirraWatchAgentTray.ps1",
                       "taskkill.exe", "TrayAutostart"):
            self.assertIn(needle, wxs)

    def test_version_alignment(self):
        self.assertEqual(read(ROOT, "VERSION").strip(), "0.6.2")
        for name in ("Build-All.cmd", "KirraWatchAgent.iss",
                     "KirraWatchAgent.wxs"):
            self.assertIn("0.6.2", read(WI, name), name)


if __name__ == "__main__":
    unittest.main()
