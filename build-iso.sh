#!/usr/bin/env bash
# KirraWatch ISO sample build (Debian live-build, same base as KirraNAS).
# KirraWatch is the default main app; Wazuh/KirraNAS/KirraBackup/
# KirraGate/KirraNVR are user-choice optional installs (iso/apps.conf).
#
#   ./build-iso.sh --dry-run          print config/steps, change nothing
#   ./build-iso.sh --config-only      write live-build config tree only
#   sudo ./build-iso.sh               build amd64 ISO (Debian + live-build)
#   sudo ./build-iso.sh --arch i386   i386 feasibility build (see docs/ISO.md)
#
# No ISO exists until a build completes and SHA256 + VM test pass.
set -euo pipefail
VERSION="${KIRRAWATCH_VERSION:-0.3.0}"
ARCH="amd64"; MODE="build"
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) MODE="dry" ;;
    --config-only) MODE="config" ;;
    --arch) ARCH="${2:?--arch needs amd64 or i386}"; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac; shift
done
case "$ARCH" in amd64|i386) ;; *) echo "--arch must be amd64 or i386" >&2; exit 2 ;; esac
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="${KIRRAWATCH_ISO_WORK:-$REPO_DIR/iso-build}"
OUT="kirrawatch-${VERSION}-${ARCH}.iso"
log() { printf '\n==> %s\n' "$*"; }

if [ "$MODE" = "dry" ]; then
  cat <<EOF
[dry-run] KirraWatch ISO sample — same Debian live-build base as KirraNAS
[dry-run] arch=$ARCH (amd64 first; i386 = KirraWatch-only lite, see docs/ISO.md)
[dry-run] config tree: $WORK/config/{package-lists,hooks/live,includes.chroot}
[dry-run] lb config --distribution bookworm --architectures $ARCH --binary-images iso-hybrid
[dry-run] packages: python3 openssh-server curl ca-certificates (docker only if Wazuh/app selected)
[dry-run] bake KirraWatch -> /opt/kirrawatch, kirrawatch.service, first-boot banner
[dry-run] apps: KirraWatch default main; optional user choice Wazuh/KirraNAS/KirraBackup/KirraGate/KirraNVR (iso/apps.conf)
[dry-run] first boot: portal IP banner, setup wizard admin, TOTP/passkey, syslog 5514 / flow 2055 / sFlow 6343 / SNMP 1162, agent enrol
[dry-run] lb build -> $OUT + SHA256, then iso/vm-test.sh $OUT <sha256>
[dry-run] No ISO is created by --dry-run.
EOF
  exit 0
fi

log "Writing live-build config in $WORK (arch $ARCH)"
mkdir -p "$WORK/config/package-lists" "$WORK/config/hooks/live" \
         "$WORK/config/includes.chroot/opt/kirrawatch" \
         "$WORK/config/includes.chroot/etc/kirrawatch-iso"
cp -r "$REPO_DIR/app.py" "$REPO_DIR/README.md" "$REPO_DIR/LICENSE" \
      "$REPO_DIR/VERSION" "$REPO_DIR/CHANGELOG.md" "$WORK/config/includes.chroot/opt/kirrawatch/"
cp -r "$REPO_DIR/assets" "$REPO_DIR/agent" "$REPO_DIR/docs" \
      "$WORK/config/includes.chroot/opt/kirrawatch/"
cp "$REPO_DIR/iso/apps.conf" "$WORK/config/includes.chroot/etc/kirrawatch-iso/apps.conf"
cp "$REPO_DIR/iso/first-boot.sh" "$WORK/config/includes.chroot/etc/kirrawatch-iso/first-boot.sh"
cp "$REPO_DIR/iso/kirrawatch-banner.sh" "$WORK/config/includes.chroot/etc/kirrawatch-iso/kirrawatch-banner.sh"

cat > "$WORK/config/package-lists/kirrawatch.list.chroot" <<'EOF'
python3
openssh-server
curl
ca-certificates
EOF
# Docker only when an optional container app is selected in apps.conf.
if grep -Eq '^(WAZUH|KIRRANAS|KIRRABACKUP|KIRRAGATE|KIRRANVR)=yes' "$REPO_DIR/iso/apps.conf"; then
  printf 'docker.io\ndocker-compose\n' >> "$WORK/config/package-lists/kirrawatch.list.chroot"
fi

cat > "$WORK/config/hooks/live/0100-kirrawatch.hook.chroot" <<'HOOK'
#!/bin/sh
set -e
id kirrawatch >/dev/null 2>&1 || useradd --system --home-dir /opt/kirrawatch \
  --shell /usr/sbin/nologin kirrawatch
chown -R kirrawatch:kirrawatch /opt/kirrawatch
cat > /etc/systemd/system/kirrawatch.service <<'UNIT'
[Unit]
Description=KirraWatch — monitor any firewall, router or server log in plain English
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=kirrawatch
WorkingDirectory=/opt/kirrawatch
ExecStart=/usr/bin/python3 /opt/kirrawatch/app.py
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/kirrawatch-first-boot.service <<'UNIT'
[Unit]
Description=KirraWatch first-boot banner (portal IP, setup, enrol)
After=kirrawatch.service network-online.target
[Service]
Type=oneshot
ExecStart=/bin/bash /etc/kirrawatch-iso/first-boot.sh
StandardOutput=tty
TTYPath=/dev/tty1
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable kirrawatch kirrawatch-first-boot || true
chmod +x /etc/kirrawatch-iso/first-boot.sh /etc/kirrawatch-iso/kirrawatch-banner.sh
# Shell branding, same style as KirraNAS: logo/banner, name, version,
# hostname, portal IP — login MOTD, pre-login issue, interactive shell.
mkdir -p /etc/update-motd.d /etc/profile.d
cp /etc/kirrawatch-iso/kirrawatch-banner.sh /etc/update-motd.d/99-kirrawatch
chmod +x /etc/update-motd.d/99-kirrawatch
printf '%s\n' 'sh /etc/kirrawatch-iso/kirrawatch-banner.sh' > /etc/profile.d/kirrawatch-banner.sh
printf 'KirraWatch - web portal https://kirrawatch.local:9443/ (see login banner)\n' > /etc/issue
# No default credentials, no baked tokens: setup wizard creates the admin.
HOOK
chmod +x "$WORK/config/hooks/live/0100-kirrawatch.hook.chroot"
echo "Config written: $WORK (apps: $(grep -c '=yes' "$REPO_DIR/iso/apps.conf") selected, KirraWatch default main)"

if [ "$MODE" = "config" ]; then
  echo "Config-only done. No ISO created. Build: sudo ./build-iso.sh --arch $ARCH"
  exit 0
fi

if ! command -v lb >/dev/null 2>&1; then
  cat >&2 <<'EOF'
BLOCKER: live-build (lb) is not installed on this host, so no ISO was built.
On a Debian build host (same base as KirraNAS ISO):
  sudo apt-get update && sudo apt-get install -y live-build
  sudo ./build-iso.sh            # amd64 first
Then verify: sha256sum kirrawatch-*.iso && iso/vm-test.sh kirrawatch-*.iso <sha256>
EOF
  exit 1
fi
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo ./build-iso.sh" >&2; exit 1; }
cd "$WORK"
lb config --distribution bookworm --architectures "$ARCH" \
  --binary-images iso-hybrid --debian-installer live \
  --archive-areas "main contrib non-free non-free-firmware"
log "Building ISO $OUT (this takes a while)"
lb build
mv -f "live-image-${ARCH}.hybrid.iso" "$REPO_DIR/$OUT"
log "Done: $OUT"
sha256sum "$REPO_DIR/$OUT" | tee "$REPO_DIR/$OUT.sha256"
echo "VM test next: iso/vm-test.sh $OUT \$(cut -d' ' -f1 $OUT.sha256)"
