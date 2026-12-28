# PyInstaller spec — build on Windows: pyinstaller kirrawatch-server.spec
# Produces dist\KirraWatchServer.exe (wizard + service + status/backup).
# Bundles app.py + assets so --service-run runs the real KirraWatch server.
# No Python/Docker/WSL needed on target. Unsigned unless build script signs.
import os
HERE = os.path.dirname(os.path.abspath(SPEC))
ROOT = os.path.dirname(HERE)
ICON = os.path.join(HERE, "assets", "kirrawatch.ico")
datas = [(os.path.join(ROOT, "app.py"), "."),
         (os.path.join(ROOT, "assets"), "assets"),
         (os.path.join(ROOT, "config.example.json"), ".")]
a = Analysis([os.path.join(HERE, "kirrawatch_windows.py")], pathex=[HERE, ROOT],
             binaries=[], datas=datas, hiddenimports=["app", "tkinter"],
             hookspath=[], runtime_hooks=[], excludes=["test", "unittest"],
             noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="KirraWatchServer",
          debug=False, strip=False, upx=True, console=True,
          icon=ICON, version=os.path.join(HERE, "version.txt"))
