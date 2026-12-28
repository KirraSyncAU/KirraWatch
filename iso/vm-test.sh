#!/usr/bin/env bash
# VM test for a built KirraWatch ISO. Usage: iso/vm-test.sh <iso> [sha256]
set -euo pipefail
ISO="${1:?Usage: iso/vm-test.sh <kirrawatch-*.iso> [expected-sha256]}"
[ -f "$ISO" ] || { echo "ISO not found: $ISO — no ISO exists until build-iso.sh completes on a Debian live-build host." >&2; exit 1; }
echo "== SHA256 =="; sha256sum "$ISO"
if [ -n "${2:-}" ]; then echo "$2  $ISO" | sha256sum -c -; fi
if command -v qemu-system-x86_64 >/dev/null 2>&1; then
  echo "== Booting VM (2GB RAM, user net, portal forwarded to localhost:8767/9443) =="
  exec qemu-system-x86_64 -m 2048 -smp 2 -cdrom "$ISO" -boot d \
    -netdev user,id=n0,hostfwd=tcp::8767-:8767,hostfwd=tcp::9443-:9443 \
    -device virtio-net-pci,netdev=n0
else
  cat <<'EOF'
qemu-system-x86_64 not installed. On the test host:
  sudo apt-get install -y qemu-system-x86
  iso/vm-test.sh kirrawatch-<version>-amd64.iso <sha256>
Or attach the ISO to a Proxmox VM (2 cores / 2GB / 16GB, virtio net),
boot, note the first-boot banner IP, then verify:
  [ ] portal https://kirrawatch.local:9443/ (CA trust) + setup wizard
  [ ] admin created, TOTP/passkey enabled
  [ ] syslog test event arrives (5514), flow collector listening (2055)
  [ ] agent enrols, OS Logs row appears, ticketing test received
EOF
  exit 1
fi
