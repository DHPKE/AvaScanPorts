#!/bin/sh
# Installs or updates the AvaScan web edition from the latest release of
# DHPKE/AvaScanPorts, on ARM Debian 13 as root: 32-bit (armhf, e.g. the AMX Enzo)
# or 64-bit (arm64, e.g. a Raspberry Pi with Raspberry Pi OS 64-bit).
#
#   install.sh            install, or update when a newer build is out
#   install.sh --check    only say whether an update is available
#   install.sh --remove   stop and remove it
#
# It runs as the system user "avascan" with only the network capabilities it
# needs, and listens on 127.0.0.1:8090: put it behind a reverse proxy with a
# login (the Enzo WebUI does this at https://<device>:9090/apps/avascan/).
set -eu
REPO=${AVASCAN_REPO:-DHPKE/AvaScanPorts}
BIN=/usr/local/bin/avascan-web
UNIT=/etc/systemd/system/avascan-web.service
VERFILE=/usr/local/share/avascan-web/VERSION

say() { echo "==> $*"; }
die() { echo "error: $*" >&2; exit 1; }
installed_version() { cat "$VERFILE" 2>/dev/null || echo none; }

[ "$(id -u)" = 0 ] || die "run as root"

if [ "${1:-}" = "--remove" ]; then
  say "Removing AvaScan"
  systemctl disable --now avascan-web.service 2>/dev/null || true
  rm -f "$UNIT" "$BIN"
  rm -rf "$(dirname "$VERFILE")" /var/lib/avascan
  systemctl daemon-reload
  id avascan >/dev/null 2>&1 && userdel avascan
  say "AvaScan removed"
  exit 0
fi

arch=$(dpkg --print-architecture 2>/dev/null || uname -m)
case "$arch" in
  armhf|armv7l) ASSET=avascan-web-armv7 ;;
  arm64|aarch64) ASSET=avascan-web-arm64 ;;
  *) die "builds are published for armhf and arm64 only, this is $arch" ;;
esac
command -v curl >/dev/null || die "curl is needed"

# Every file from one release: GitHub caches each releases/latest/download link on
# its own for a while, so right after a release they can point to different releases.
url=$(curl -fsSL --retry 3 --max-time 30 -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") ||
  die "github.com/$REPO cannot be reached"
tag=${url##*/}
case $tag in '' | *[!A-Za-z0-9._-]* | latest) die "no release found at github.com/$REPO" ;; esac
BASE=https://github.com/$REPO/releases/download/$tag

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() { curl -fsSL --retry 3 -o "$tmp/$1" "$BASE/$1" || die "cannot download $BASE/$1"; }

fetch VERSION
latest=$(cat "$tmp/VERSION")
current=$(installed_version)
if [ "${1:-}" = "--check" ]; then
  if [ "$latest" = "$current" ]; then echo "up to date ($current)"; else echo "update available: $current -> $latest"; fi
  exit 0
fi
if [ "$latest" = "$current" ] && [ -x "$BIN" ]; then
  say "AvaScan is up to date ($current)"
  exit 0
fi

say "Downloading AvaScan $latest"
fetch SHA256SUMS
fetch $ASSET
fetch avascan-web.service
# all three files must be listed: a list that leaves one out is refused
(cd "$tmp" && grep -E "^[0-9a-f]{64}  (VERSION|$ASSET|avascan-web.service)\$" SHA256SUMS > sums &&
  [ "$(wc -l < sums)" -eq 3 ] && sha256sum -c --quiet sums) ||
  die "checksum mismatch - nothing was changed"

if ! id avascan >/dev/null 2>&1; then
  say "Creating the system user avascan"
  useradd --system --no-create-home --home-dir /var/lib/avascan --shell /usr/sbin/nologin avascan
fi
was_running=no
systemctl is-active --quiet avascan-web.service && was_running=yes
install -m 0755 "$tmp/$ASSET" "$BIN"
install -m 0644 "$tmp/avascan-web.service" "$UNIT"
install -d -m 0755 "$(dirname "$VERFILE")"
install -m 0644 "$tmp/VERSION" "$VERFILE"
systemctl daemon-reload
systemctl enable --quiet avascan-web.service
if [ "$current" = none ] || [ "$was_running" = yes ]; then
  systemctl restart avascan-web.service
fi
say "AvaScan $latest installed (was: $current)"
