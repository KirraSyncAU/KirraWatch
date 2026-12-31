# -*- mode: python ; coding: utf-8 -*-
# KirraWatchAgent.exe - installed agent (PyInstaller onefile, Windows).
# Build: agent\windows-installer\Build-All.cmd -> build-agent\
# KirraWatchAgent.exe, packaged by Inno Setup EXE + WiX MSI + portable
# ZIP. asInvoker: tray/portal open without UAC; Post-Install apply
# elevates its own script. Scheduled task runs --loop at logon.
# Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
# Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
import pathlib
HERE = pathlib.Path(SPECPATH).resolve()
ROOT = HERE.parent.parent
datas = [
    (str(HERE / "KirraWatchAgentTray.ps1"), "."),
    (str(HERE / "kirrawatch.ico"), "."),
    (str(HERE / "kirrawatch.png"), "."),
    (str(ROOT / "LICENSE"), "."),
    (str(ROOT / "VERSION"), "."),
]
a = Analysis(
    [str(ROOT / "agent" / "kirrawatch_agent.py")],
    pathex=[str(ROOT), str(ROOT / "agent")],
    binaries=[],
    datas=datas,
    hiddenimports=['agent_portal', 'postinstall', 'preinstall',
                   'preinstall_essential8', 'preinstall_kirraapps',
                   'preinstall_kirrasecure'],
    hookspath=[], hooksconfig={}, runtime_hooks=[],
    excludes=["test", "unittest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="KirraWatchAgent",
    debug=False, bootloader_ignore_signals=False, strip=False,
    upx=False, upx_exclude=[], runtime_tmpdir=None,
    console=True,          # --version/--status/--loop output visible
    disable_windowed_traceback=False,
    argv_emulation=False, target_arch=None, codesign_identity=None,
    entitlements_file=None,
    icon=str(HERE / "kirrawatch.ico"),
    uac_admin=False,
)
