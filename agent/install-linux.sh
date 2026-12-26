#!/bin/bash
# Sample installer — KirraWatch Agent on Linux (systemd). Usage: sudo ./install-linux.sh SERVER TOKEN
set -euo pipefail
SERVER="${1:?server url}"; TOKEN="${2:?agent token}"
install -d /opt/kirrawatch-agent
install -m 755 "$(dirname "$0")/kirrawatch_agent.py" /opt/kirrawatch-agent/
printf '{"server":"%s","token":"%s","interval_minutes":5,"watch_files":["/etc/passwd","/etc/ssh/sshd_config"]}\n' "$SERVER" "$TOKEN" > /etc/kirrawatch-agent.json
chmod 600 /etc/kirrawatch-agent.json
cat > /etc/systemd/system/kirrawatch-agent.service <<'UNIT'
[Unit]
Description=KirraWatch Agent
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 /opt/kirrawatch-agent/kirrawatch_agent.py --config /etc/kirrawatch-agent.json --loop
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable --now kirrawatch-agent
echo "KirraWatch Agent installed. Check KirraWatch Overview for the agent source card."
