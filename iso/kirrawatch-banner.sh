#!/bin/sh
# KirraWatch login shell banner — same style as KirraNAS banner:
# logo, name, version, hostname, portal IP. No secrets, LAN only.
VERSION="$(cat /opt/kirrawatch/VERSION 2>/dev/null || echo 0.3.0)"
HOST="$(hostname 2>/dev/null || echo kirrawatch)"
IPS="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.' | grep -v '^127\.' || true)"
echo ""
echo "        .-========-."
echo "       /  KirraWatch \\"
echo "      |   .-\"\"\"\"-.   |"
echo "      |  /  (o)   \\  |     KirraWatch $VERSION"
echo "       \\ \\  \\__/  / /      Monitor any firewall, router or"
echo "        '-.______.-'       server log in plain English"
echo "  ============================================================"
echo "   KirraWatch $VERSION  -  Syncing Technology for You"
echo "  ============================================================"
echo "   Hostname   : $HOST"
if [ -n "$IPS" ]; then
  for ip in $IPS; do echo "   Web portal : http://$ip:8767/  (HTTPS https://kirrawatch.local:9443/)"; done
else
  echo "   Web portal : https://kirrawatch.local:9443/  (waiting for network/DHCP)"
fi
echo "   Syslog/flow: 5514 UDP+TCP / NetFlow 2055 / sFlow 6343 / SNMP 1162"
echo "   First open : create your admin account (no default password),"
echo "                then enable TOTP 2FA / passkey in Settings > Security"
echo "   Agent enrol: Integrations > KirraWatch Agent > token"
echo "   Docs/GitHub: https://github.com/KirraSyncAU/KirraWatch"
echo "   LAN only   - do not port-forward. Concept, idea and project"
echo "                management - Rasel Mahmud"
echo "  ============================================================"
echo ""
