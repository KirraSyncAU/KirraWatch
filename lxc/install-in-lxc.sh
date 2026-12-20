#!/bin/bash
# Run inside an existing Debian/Ubuntu LXC as root.
set -e
apt-get update && apt-get install -y python3
id kirra >/dev/null 2>&1 || useradd -r -m kirra
mkdir -p /opt/kirrawatch/assets
cp app.py config.example.json /opt/kirrawatch/
cp assets/icon.webp /opt/kirrawatch/assets/ 2>/dev/null || true
[ -f /opt/kirrawatch/config.json ] || cp config.example.json /opt/kirrawatch/config.json
chown -R kirra /opt/kirrawatch
cat > /etc/systemd/system/kirrawatch.service <<'UNIT'
[Unit]
Description=KirraWatch SIEM dashboard
After=network.target
[Service]
User=kirra
WorkingDirectory=/opt/kirrawatch
ExecStart=/usr/bin/python3 app.py
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable --now kirrawatch
echo "KirraWatch on port 8767, syslog 5514"
