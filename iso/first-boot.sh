#!/usr/bin/env bash
# KirraWatch ISO first-boot banner + checklist. No default credentials:
# the portal setup wizard creates the admin account.
set -u
[ -f /etc/kirrawatch-iso/kirrawatch-banner.sh ] && sh /etc/kirrawatch-iso/kirrawatch-banner.sh
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
IP="${IP:-<this-host-ip>}"
cat <<EOF

================================================================
 KirraWatch — monitor any firewall, router or server log
              in plain English. LAN only, never port-forward.
================================================================
 Portal (HTTPS, own CA):  https://kirrawatch.local:9443/
 Portal by IP:            http://${IP}:8767/  (redirects to HTTPS)
 First boot:              open the portal -> setup wizard creates
                          YOUR admin account (no default password)
                          -> Settings > Security: enable TOTP 2FA
                          and/or register a passkey (hostname+HTTPS)
 Point devices here:      syslog  ${IP}:5514 UDP+TCP
                          NetFlow/IPFIX ${IP}:2055 UDP
                          sFlow   ${IP}:6343 UDP
                          SNMP traps ${IP}:1162 UDP
 Agent enrol:             Integrations > KirraWatch Agent > show/generate
                          token > install agent on Windows/Linux/macOS
                          (OS Logs live capture; Android/iOS import)
 Optional apps:           see /etc/kirrawatch-iso/apps.conf — Wazuh,
                          KirraNAS, KirraBackup, KirraGate, KirraNVR are
                          user-choice installs, never forced.
================================================================
EOF
