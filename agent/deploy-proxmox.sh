#!/bin/bash
# Run ON ashi-VM-mint (VM100) after KirraWatch portal + agent are installed there.
# Installs KirraWatch Agent on Proxmox host + running LXCs via pct exec.
# Token is read from ~/kirrawatch/config.json and passed file-to-file, never printed.
# VM101/103: no QEMU guest agent configured (checked 27 Dec 2026); VM103 also
# has the KirraNAS no-DHCP installer bug — install agent there after network
# fix / guest agent, or manually inside the VM.
set -u
HOST=root@192.168.11.3
SERVER=http://192.168.11.9:8767
TOKEN=$(python3 -c "import json,os;print(json.load(open(os.path.expanduser('~/kirrawatch/config.json')))['agent']['token'])")
# stage agent + config on Proxmox host
ssh $HOST 'mkdir -p /opt/kirrawatch-agent'
scp ~/kirrawatch-agent/kirrawatch_agent.py $HOST:/opt/kirrawatch-agent/
printf '{"server":"%s","token":"%s","interval_minutes":5,"watch_files":["/etc/passwd"]}\n' "$SERVER" "$TOKEN" | ssh $HOST 'cat > /etc/kirrawatch-agent.json && chmod 600 /etc/kirrawatch-agent.json'
install_unit() {  # $1 = pct id or "host"
  UNIT='[Unit]
Description=KirraWatch Agent
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 /opt/kirrawatch-agent/kirrawatch_agent.py --config /etc/kirrawatch-agent.json --loop
Restart=on-failure
[Install]
WantedBy=multi-user.target'
  if [ "$1" = host ]; then
    printf '%s\n' "$UNIT" | ssh $HOST 'cat > /etc/systemd/system/kirrawatch-agent.service && systemctl daemon-reload && systemctl enable --now kirrawatch-agent && systemctl is-active kirrawatch-agent'
  else
    ssh $HOST "pct push $1 /opt/kirrawatch-agent/kirrawatch_agent.py /opt/kirrawatch-agent/kirrawatch_agent.py --perms 755 2>/dev/null || (pct exec $1 -- mkdir -p /opt/kirrawatch-agent && pct push $1 /opt/kirrawatch-agent/kirrawatch_agent.py /opt/kirrawatch-agent/kirrawatch_agent.py --perms 755)"
    ssh $HOST "pct push $1 /etc/kirrawatch-agent.json /etc/kirrawatch-agent.json --perms 600"
    printf '%s\n' "$UNIT" | ssh $HOST "pct exec $1 -- sh -c 'cat > /etc/systemd/system/kirrawatch-agent.service && systemctl daemon-reload && systemctl enable --now kirrawatch-agent && systemctl is-active kirrawatch-agent'"
  fi
}
echo "== Proxmox host"; install_unit host || echo "host failed"
for id in 102 104 105 112 126 127; do
  echo "== LXC $id"
  ssh $HOST "timeout 12 pct exec $id -- sh -c 'hostname; command -v python3'" || { echo "skip $id (no python3/exec timeout)"; continue; }
  install_unit $id || echo "LXC $id install failed"
done
sleep 8
python3 - <<'PY'
import sqlite3, os
db = sqlite3.connect(os.path.expanduser("~/kirrawatch/kirrawatch.db"))
print("Agent devices in portal DB:")
for r in db.execute("SELECT device,src_ip,COUNT(*),MAX(ts) FROM events WHERE vendor='kirrawatch-agent' GROUP BY device,src_ip"):
    print(" ", r)
PY
