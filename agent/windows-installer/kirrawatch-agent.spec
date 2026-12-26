# PyInstaller spec — build on Windows:  pyinstaller kirrawatch-agent.spec
# Produces dist\KirraWatchAgent.exe (agent) + dist\KirraWatchAgentSetup.exe (GUI setup)
# No Python needed on target machines. Unsigned unless build-windows.ps1 signs.
import os
HERE = os.path.dirname(os.path.abspath(SPEC))
_candidates = [os.path.join(HERE, "..", "kirrawatch_agent.py"),
               os.path.join(HERE, "kirrawatch_agent.py"),
               os.path.join(HERE, "..", "agent", "kirrawatch_agent.py")]
AGENT = next((c for c in _candidates if os.path.exists(c)), _candidates[0])
SETUP = os.path.join(HERE, "kirrawatch_setup.py")
ICON = os.path.join(HERE, "assets", "kirrawatch.ico")

def onefile(script, name, console):
    a = Analysis([script], pathex=[HERE], binaries=[], datas=[],
                 hiddenimports=[], hookspath=[], runtime_hooks=[],
                 excludes=["test", "unittest"], noarchive=False)
    pyz = PYZ(a.pure)
    return EXE(pyz, a.scripts, a.binaries, a.datas, [], name=name,
               debug=False, strip=False, upx=True, console=console,
               icon=ICON, version=os.path.join(HERE, "version.txt"))

agent_exe = onefile(AGENT, "KirraWatchAgent", console=True)      # --once/--loop/--status
setup_exe = onefile(SETUP, "KirraWatchAgentSetup", console=False)  # GUI server/token
