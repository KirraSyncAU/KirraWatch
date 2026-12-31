# -*- mode: python ; coding: utf-8 -*-
# KirraWatchAgent-Portable.exe - onefile portable EXE (Windows).
# Build: agent\windows-installer\Build-PortableExe.ps1 (called by
# Build-All.cmd) -> downloads\KirraWatchAgent-Portable.exe
# Manifest requireAdministrator via uac_admin=True (see
# KirraWatchAgent-Portable.manifest beside this spec). Portable = no
# install, NO login, tray + local portal 127.0.0.1:8782 in browser.
# Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
# Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
import pathlib
HERE = pathlib.Path(SPECPATH).resolve()
ROOT = HERE.parent.parent
datas = [
    (str(HERE / "KirraWatchAgentTray.ps1"), "."),
    (str(HERE / "kirrawatch.ico"), "."),
    (str(HERE / "kirrawatch.png"), "."),
    (str(HERE / "portable" / "portable.flag"), "."),
    (str(HERE / "portable" / "README.txt"), "."),
    (str(ROOT / "LICENSE"), "."),
    (str(ROOT / "VERSION"), "."),
]
a = Analysis(
    [str(ROOT / "agent" / "portable_exe.py")],
    pathex=[str(ROOT), str(ROOT / "agent")],
    binaries=[],
    datas=datas,
    hiddenimports=['kirrawatch_agent', 'agent_portal', 'postinstall',
                   'preinstall', 'preinstall_essential8',
                   'preinstall_kirraapps', 'preinstall_kirrasecure'],
    hookspath=[], hooksconfig={}, runtime_hooks=[],
    excludes=["test", "unittest"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [],
    name="KirraWatchAgent-Portable",
    debug=False, bootloader_ignore_signals=False, strip=False,
    upx=False, upx_exclude=[], runtime_tmpdir=None,
    console=True,          # visible banner/progress, never blank
    disable_windowed_traceback=False,
    argv_emulation=False, target_arch=None, codesign_identity=None,
    entitlements_file=None,
    icon=str(HERE / "kirrawatch.ico"),
    uac_admin=True,        # manifest: requireAdministrator
)
