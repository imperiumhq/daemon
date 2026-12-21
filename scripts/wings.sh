#!/usr/bin/env bash
set -euo pipefail

RELEASES="${IMPERIUM_RELEASES:-https://github.com/imperiumhq/daemon/releases/download}"
VERSION="${IMPERIUM_VERSION:-}"
BIN=/usr/local/bin/imperiumd

fail() { printf '\nerror: %s\n' "$*" >&2; exit 1; }

case "${1:-}" in
  check|takeover) ;;
  *) echo "Moves a Pterodactyl machine from Wings to Imperium."; echo "Copy the command from Import in the admin area of your Imperium panel."; exit 2 ;;
esac

[ "$(id -u)" -eq 0 ] || fail "run this as root (sudo)."
[ "$(uname -s)" = Linux ] || fail "this only runs on Linux."
[ -d /run/systemd/system ] || fail "systemd was not found."
command -v curl >/dev/null || fail "curl is missing. Install it and run the command again."

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) fail "this processor ($(uname -m)) is not supported." ;;
esac

if ! "$BIN" wings --help >/dev/null 2>&1; then
  [ ! -e "$BIN" ] || fail "the imperiumd on this machine is too old for this. Update it first."
  if [ -z "$VERSION" ]; then
    PAGE="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/imperiumhq/daemon/releases/latest || true)"
    case "$PAGE" in */tag/*) VERSION="${PAGE##*/tag/}" ;; esac
  fi
  [ -n "$VERSION" ] || fail "the newest version could not be found. Set IMPERIUM_VERSION, like v1.0.0, and run the command again."
  ASSET="imperiumd-${VERSION}-linux-${ARCH}"
  TMP="$(mktemp -d)"
  trap 'rm -f "$TMP/$ASSET" "$TMP/SHA256SUMS"; rmdir "$TMP"' EXIT
  curl -fsSL --retry 3 -o "$TMP/$ASSET" "$RELEASES/$VERSION/$ASSET" || fail "could not download imperiumd $VERSION."
  curl -fsSL --retry 3 -o "$TMP/SHA256SUMS" "$RELEASES/$VERSION/SHA256SUMS" || fail "could not download the checksums of $VERSION."
  WANT="$(awk -v a="$ASSET" '$2 == a || $2 == "*" a {print $1}' "$TMP/SHA256SUMS")"
  HAVE="$(sha256sum "$TMP/$ASSET" | awk '{print $1}')"
  [ -n "$WANT" ] && [ "$WANT" = "$HAVE" ] || fail "the download does not match its checksum. Nothing was installed."
  chmod 0755 "$TMP/$ASSET"
  "$TMP/$ASSET" wings --help >/dev/null 2>&1 || fail "imperiumd $VERSION can not move machines from Wings yet. Use a newer version."
  if [ "$1" = check ]; then
    "$TMP/$ASSET" wings "$@"
    exit
  fi
  install -m 0755 "$TMP/$ASSET" "$BIN"
fi

"$BIN" wings "$@"
