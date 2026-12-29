#!/usr/bin/env bash
# KirraWatch installer for Debian/Ubuntu (CasaOS-style one-liner).
#
#   curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraWatch/main/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/KirraSyncAU/KirraWatch/main/install.sh | sudo bash -s -- --with-docker
#
# Idempotent: safe to re-run to update. Existing config.json/state are kept.
# Add --with-docker if you want the one-click Wazuh install from the dashboard.
set -euo pipefail

APP="kirrawatch"
APP_NAME="KirraWatch"
REPO="KirraSyncAU/KirraWatch"
PORT="8767"
BRANCH="${KIRRA_BRANCH:-main}"
INSTALL_DIR="${KIRRA_INSTALL_DIR:-/opt/$APP}"
SERVICE_USER="${KIRRA_SERVICE_USER:-$APP}"
WITH_DOCKER="0"
DRY_RUN=0
UNINSTALL=0
PURGE=0
EXTRA_PKGS=""

usage() {
  cat <<EOF
$APP_NAME installer (Debian/Ubuntu)

Usage:
  install.sh [--with-docker|--no-docker] [--branch NAME] [--dry-run]
  install.sh --uninstall [--purge]

Options:
  --with-docker   Install Docker Engine + Compose plugin if missing
  --no-docker     Do not install Docker
  --branch NAME   GitHub branch to install (default: main)
  --dry-run       Print what would happen, change nothing
  --uninstall     Stop/remove the systemd service (keeps $INSTALL_DIR data)
  --purge         With --uninstall, also delete $INSTALL_DIR
  -h, --help      This help

Environment: KIRRA_INSTALL_DIR, KIRRA_SERVICE_USER, KIRRA_BRANCH
Dashboard:   https://kirrawatch.local:9443/ (own CA; http://<host>:$PORT/ redirects + agent ingest)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --with-docker) WITH_DOCKER=1 ;;
    --no-docker) WITH_DOCKER=0 ;;
    --branch) BRANCH="${2:?--branch needs a name}"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

log() { printf '\n==> %s\n' "$*"; }
run() {
  if [ "$DRY_RUN" = 1 ]; then printf '[dry-run] %s\n' "$*"; else "$@"; fi
}

# Re-exec with sudo when needed (not for --help/--dry-run).
if [ "$(id -u)" -ne 0 ] && [ "$DRY_RUN" = 0 ]; then
  if command -v sudo >/dev/null 2>&1 && [ -f "$0" ]; then
    exec sudo -E bash "$0" "$@"
  fi
  echo "Please run as root (or install sudo): curl ... | sudo bash" >&2
  exit 1
fi

uninstall() {
  log "Uninstalling $APP_NAME service"
  if command -v systemctl >/dev/null 2>&1; then
    run systemctl disable --now "$APP" 2>/dev/null || true
  fi
  run rm -f "/etc/systemd/system/$APP.service"
  if command -v systemctl >/dev/null 2>&1; then run systemctl daemon-reload; fi
  if [ "$PURGE" = 1 ]; then
    log "Purging $INSTALL_DIR"
    run rm -rf "$INSTALL_DIR"
  else
    echo "Kept data/config in $INSTALL_DIR (re-run with --uninstall --purge to delete)."
  fi
  echo "$APP_NAME uninstalled."
  exit 0
}
[ "$UNINSTALL" = 1 ] && uninstall

if ! command -v apt-get >/dev/null 2>&1 && [ "$DRY_RUN" = 0 ]; then
  echo "This installer targets Debian/Ubuntu (apt-get not found)." >&2
  echo "Manual install: git clone https://github.com/$REPO.git && cd $APP && python3 app.py" >&2
  exit 1
fi

log "Installing packages (python3 $EXTRA_PKGS)"
export DEBIAN_FRONTEND=noninteractive
run apt-get update -qq
# shellcheck disable=SC2086
run apt-get install -y -qq python3 ca-certificates curl tar openssl avahi-daemon $EXTRA_PKGS || run apt-get install -y -qq python3 ca-certificates curl tar openssl $EXTRA_PKGS

if [ "$WITH_DOCKER" = 1 ]; then
  if command -v docker >/dev/null 2>&1; then
    log "Docker already installed: $(docker --version 2>/dev/null || echo present)"
  else
    log "Installing Docker Engine + Compose (official convenience script)"
    if [ "$DRY_RUN" = 1 ]; then
      echo "[dry-run] curl -fsSL https://get.docker.com | sh"
    else
      curl -fsSL https://get.docker.com | sh
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then
    run systemctl enable --now docker || true
  fi
fi

# --- Fetch source: local checkout if beside this script, else GitHub tarball
SCRIPT_DIR=""
case "${BASH_SOURCE[0]:-}" in
  */*) SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)" ;;
esac
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/app.py" ] && [ "${KIRRA_FORCE_DOWNLOAD:-0}" != 1 ]; then
  log "Installing from local checkout: $SCRIPT_DIR"
  SRC="$SCRIPT_DIR"
else
  TARBALL="https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz"
  log "Downloading $APP_NAME from $TARBALL"
  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] curl -fsSL $TARBALL | tar -xz -C $STAGE --strip-components=1"
    SRC="$STAGE"
  else
    curl -fsSL "$TARBALL" | tar -xz -C "$STAGE" --strip-components=1
    SRC="$STAGE"
  fi
fi

# --- Install files, preserving existing config/state on update
log "Installing to $INSTALL_DIR"
run mkdir -p "$INSTALL_DIR"
KEEP="$(mktemp -d)"
for f in config.json state.json; do
  if [ -f "$INSTALL_DIR/$f" ]; then run cp -a "$INSTALL_DIR/$f" "$KEEP/$f"; fi
done
if [ "$DRY_RUN" = 0 ]; then
  # Copy app files (not VCS/caches); config.json restored afterwards.
  (cd "$SRC" && tar --exclude='./.git' --exclude='./__pycache__' \
      --exclude='./config.json' -cf - .) | (cd "$INSTALL_DIR" && tar -xf -)
  for f in config.json state.json; do
    if [ -f "$KEEP/$f" ]; then cp -a "$KEEP/$f" "$INSTALL_DIR/$f"; fi
  done
  if [ ! -f "$INSTALL_DIR/config.json" ] && [ -f "$INSTALL_DIR/config.example.json" ]; then
    cp "$INSTALL_DIR/config.example.json" "$INSTALL_DIR/config.json"
  fi
else
  echo "[dry-run] copy $SRC -> $INSTALL_DIR (preserving config.json/state.json)"
fi
rm -rf "$KEEP"

# --- Service user + permissions
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  log "Creating service user $SERVICE_USER"
  run useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" || true
fi
run chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR" || true
if [ "$WITH_DOCKER" = 1 ] && getent group docker >/dev/null 2>&1; then
  run usermod -aG docker "$SERVICE_USER" || true
fi

# --- systemd service
log "Writing systemd service $APP.service"
if [ "$DRY_RUN" = 1 ]; then
  echo "[dry-run] write /etc/systemd/system/$APP.service (User=$SERVICE_USER, port $PORT)"
else
  cat > "/etc/systemd/system/$APP.service" <<UNIT
[Unit]
Description=$APP_NAME dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
WorkingDirectory=$INSTALL_DIR
ExecStart=/usr/bin/python3 $INSTALL_DIR/app.py --port $PORT
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  run systemctl daemon-reload
  run systemctl enable "$APP"
  run systemctl restart "$APP"
  if [ "$DRY_RUN" = 0 ]; then
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      if curl -fsS -o /dev/null "http://127.0.0.1:$PORT/health" 2>/dev/null; then break; fi
      sleep 1
    done
  fi
else
  echo "systemd not running here; start manually: python3 $INSTALL_DIR/app.py --port $PORT"
fi

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$IP" ] || IP="<host>"
# Hostname inclusion (0.5.3): kirrawatch.local resolves on this host itself, and
# avahi-daemon (mDNS, installed above when available) helps LAN clients
# resolve .local names. Clients that still cannot resolve it need one
# router/DNS/hosts entry: kirrawatch.local -> $IP (passkeys need the
# hostname over HTTPS, never an IP address).
if [ "$DRY_RUN" = 0 ] && [ "$IP" != "<host>" ]; then
  # Replace any stale kirrawatch.local line, then add the current IP.
  sed -i -E '/[[:space:]]kirrawatch\.local([[:space:]]|$)/d' /etc/hosts 2>/dev/null || true
  printf '%s\tkirrawatch.local kirrawatch\n' "$IP" >> /etc/hosts 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl enable --now avahi-daemon >/dev/null 2>&1 || true
  fi
fi
cat <<EOF

$APP_NAME installed.
  Dashboard : https://kirrawatch.local:9443/  (mDNS/hosts on this host; if a client cannot resolve it, add DNS/hosts kirrawatch.local -> $IP)
  Health    : http://$IP:$PORT/health  (public JSON status/version/uptime/checks; HEAD supported)
  CA cert   : http://$IP:$PORT/kirrawatch-ca.crt  (download + trust once per device)
  Service   : systemctl status $APP
  Logs      : journalctl -u $APP -f
  Update    : re-run this installer (config/state are preserved)
  Uninstall : sudo bash install.sh --uninstall

WARNING: LAN only - never port-forward $PORT/9443/5514/2055/6343/1162.
First run: create admin, then Settings > Security: trust CA, enable 2FA/passkey.
EOF
