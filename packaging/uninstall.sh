#!/usr/bin/env sh
set -eu

# LiteGuard safe uninstall & emergency firewall cleanup script (AT-28)
# Never flushes user firewall rulesets or deletes SSH configuration.
# Preserves /var/lib/liteguard backups unless PURGE_DATA=yes is explicitly passed.

PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="${CONFIG_DIR:-/etc/vps-sentinel}"
LITEGUARD_CONFIG_DIR="${LITEGUARD_CONFIG_DIR:-/etc/liteguard}"
DATA_DIR="${DATA_DIR:-/var/lib/vps-sentinel}"
LITEGUARD_DATA_DIR="${LITEGUARD_DATA_DIR:-/var/lib/liteguard}"
PURGE_DATA="${PURGE_DATA:-no}"

if [ "$(id -u)" -ne 0 ]; then
  echo "please run as root: sudo sh packaging/uninstall.sh" >&2
  exit 1
fi

if command -v vps-sentinel >/dev/null 2>&1; then
  echo "[uninstall] releasing LiteGuard/Sentinel managed temporary blocks only..."
  vps-sentinel blocks unblock-all >/dev/null 2>&1 || true
fi

if command -v systemctl >/dev/null 2>&1; then
  for svc in liteguard-panel vps-sentinel-panel vps-sentinel; do
    if systemctl is-active "$svc" >/dev/null 2>&1; then
      systemctl stop "$svc" || true
    fi
    if systemctl is-enabled "$svc" >/dev/null 2>&1; then
      systemctl disable "$svc" || true
    fi
    rm -f "/etc/systemd/system/${svc}.service"
  done
  systemctl daemon-reload || true
fi

rm -f "$PREFIX/bin/vps-sentinel" "$PREFIX/bin/vs" "$PREFIX/bin/vps-sentinel-panel" "$PREFIX/bin/liteguard-panel"

if [ "$PURGE_DATA" = "yes" ]; then
  echo "[uninstall] PURGE_DATA=yes specified: removing $DATA_DIR, $LITEGUARD_DATA_DIR, $CONFIG_DIR, $LITEGUARD_CONFIG_DIR"
  rm -rf "$DATA_DIR" "$LITEGUARD_DATA_DIR" "$CONFIG_DIR" "$LITEGUARD_CONFIG_DIR"
else
  echo "[uninstall] binaries and services removed cleanly; preserved data & backups in $DATA_DIR / $LITEGUARD_DATA_DIR"
  echo "[uninstall] existing firewall policies and /etc/ssh configs were untouched."
fi
