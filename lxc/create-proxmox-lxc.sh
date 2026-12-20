#!/bin/bash
# Run on the Proxmox host as root. Creates CT 122 (override: CTID=123 ./create-proxmox-lxc.sh)
set -e
CTID="${CTID:-122}"
TEMPLATE="${TEMPLATE:-local:vztmpl/debian-12-standard_12.12-1_amd64.tar.zst}"
pct create "$CTID" "$TEMPLATE" --hostname kirrawatch --cores 1 --memory 512 --swap 512 \
  --rootfs local-lvm:4 --net0 name=eth0,bridge=vmbr0,ip=dhcp --unprivileged 1 --onboot 1
pct start "$CTID"
echo "CT $CTID started. Copy this repo in, then run lxc/install-in-lxc.sh inside it."
