#!/usr/bin/env bash
# Make standalone KirraWatch BuildKit zip: app.py+assets at root beside
# agent/ and windows-server/ so Build-All.cmd works after unzip anywhere.
set -euo pipefail
cd "$(dirname "$0")"
VER="${1:-0.5.3}"
OUT="${2:-$HOME/workspace/KirraWatch-BuildKit-$VER.zip}"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
ROOT="$STAGE/KirraWatch-BuildKit-$VER"; mkdir -p "$ROOT"
cp Build-All.cmd README-BUILD-KIT.md app.py VERSION LICENSE config.example.json "$ROOT/"
cp -r assets agent windows-server "$ROOT/"
find "$ROOT" -name __pycache__ -type d -prune -exec rm -rf {} +
find "$ROOT" -name '*.pyc' -delete
# Verify required paths before zipping (the 0.5.0 first kit missed app.py)
for p in Build-All.cmd app.py assets agent/kirrawatch_agent.py \
  agent/windows-installer/Build-KirraWatchAgent.cmd \
  agent/windows-installer/KirraWatchAgentTray.ps1 \
  windows-server/Build-KirraWatchServer.cmd \
  windows-server/kirrawatch_windows.py windows-server/assets/kirrawatch.ico; do
  test -e "$ROOT/$p" || { echo "MISSING in kit: $p" >&2; exit 1; }
done
grep -q '0.5.3' "$ROOT/windows-server/Build-KirraWatchServer.cmd"
grep -q 'winget' "$ROOT/windows-server/build-windows-server.ps1"
grep -q 'winget' "$ROOT/agent/windows-installer/build-windows.ps1"
# WiX v5 schema guard: .wxs must be well-formed XML with no <Condition>
# child element (WIX0005 broke agent MSI 28 Dec; server comment had '--')
python3 - "$ROOT/agent/windows-installer/KirraWatchAgent.wxs" \
          "$ROOT/windows-server/KirraWatchServer.wxs" <<'PY'
import sys, xml.etree.ElementTree as ET
for f in sys.argv[1:]:
    root = ET.parse(f).getroot()
    bad = [e.tag for e in root.iter() if e.tag.endswith('}Condition')]
    assert not bad, f"{f}: <Condition> child element not allowed in WiX v5"
    print("wxs OK:", f)
PY
# Inno guard: UninstallSilent raises during Setup; must be IsUninstaller-guarded
for iss in "$ROOT/agent/windows-installer/KirraWatchAgent.iss" "$ROOT/windows-server/KirraWatchServer.iss"; do
  grep -q 'if not IsUninstaller' "$iss" || { echo "UNGUARDED UninstallSilent: $iss" >&2; exit 1; }
  grep -q 'PrepareToInstall' "$iss" || { echo "NO PrepareToInstall: $iss" >&2; exit 1; }
done
# ProgramData config + visible tray guard (28 Dec Permission denied / no tray)
grep -q 'ProgramData' "$ROOT/agent/windows-installer/kirrawatch_setup.py" || { echo "setup config not ProgramData" >&2; exit 1; }
grep -q 'commonstartup' "$ROOT/agent/windows-installer/KirraWatchAgent.iss" || { echo "no tray startup shortcut" >&2; exit 1; }
grep -q 'Root: HKLM' "$ROOT/agent/windows-installer/KirraWatchAgent.iss" || { echo "tray Run not HKLM" >&2; exit 1; }
if grep -q 'skipifsilent unchecked' "$ROOT/agent/windows-installer/KirraWatchAgent.iss"; then echo "tray postinstall unchecked" >&2; exit 1; fi
rm -f "$OUT"
(cd "$STAGE" && zip -qr "$OUT" "KirraWatch-BuildKit-$VER")
unzip -l "$OUT" | tail -3
sha256sum "$OUT"; ls -l "$OUT"
