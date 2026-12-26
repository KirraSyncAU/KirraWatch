#!/bin/bash
# Sample installer — KirraWatch Agent on macOS (LaunchAgent). Usage: ./install-macos.sh SERVER TOKEN
set -euo pipefail
SERVER="${1:?server url}"; TOKEN="${2:?agent token}"
DIR="$HOME/Library/Application Support/KirraWatch"; mkdir -p "$DIR" "$HOME/Library/LaunchAgents"
cp "$(dirname "$0")/kirrawatch_agent.py" "$DIR/"
printf '{"server":"%s","token":"%s","interval_minutes":5,"watch_files":[]}\n' "$SERVER" "$TOKEN" > "$DIR/kirrawatch-agent.json"
chmod 600 "$DIR/kirrawatch-agent.json"
cat > "$HOME/Library/LaunchAgents/au.kirrasync.kirrawatch-agent.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>au.kirrasync.kirrawatch-agent</string>
<key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>$DIR/kirrawatch_agent.py</string><string>--config</string><string>$DIR/kirrawatch-agent.json</string><string>--loop</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
PLIST
launchctl load "$HOME/Library/LaunchAgents/au.kirrasync.kirrawatch-agent.plist" || true
echo "KirraWatch Agent installed. Check KirraWatch Overview for the agent source card."
