#!/usr/bin/env bash
set -euo pipefail

INDEX_URL="${IMPERIUM_INDEX_URL:-https://github.com/imperiumhq/daemon/releases/download/release-index/index.json}"
RELEASES="${IMPERIUM_RELEASES:-https://github.com/imperiumhq/daemon/releases/download}"
RELEASE_KEYS=MCowBQYDK2VwAyEAZqh/JY1TNgAg/+dL4/gr6XXTly3kwBbIFv1eCp437po=
BIN=/usr/local/bin/imperiumd
SEEN=/var/lib/imperium/release-index.json

fail() { printf '\nerror: %s\n' "$*" >&2; exit 1; }

json_get() { sed -n "s/.*\"$1\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p" "$2" | head -n 1; }

can_check() {
  command -v openssl >/dev/null || return 1
  case "$(openssl pkeyutl -help 2>&1 || true)" in *-rawin*) ;; *) return 1 ;; esac
}

signed_by_us() {
  local key
  for key in $RELEASE_KEYS; do
    printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$key" >"$TMP/key.pem"
    openssl pkeyutl -verify -pubin -inkey "$TMP/key.pem" -rawin -in "$1" -sigfile "$2" >/dev/null 2>&1 && return 0
  done
  return 1
}

open_list() {
  json_get list "$1" | base64 -d >"$TMP/list" 2>/dev/null || return 1
  json_get list_signature "$1" | base64 -d >"$TMP/list.sig" 2>/dev/null || return 1
  [ -s "$TMP/list" ] && [ -s "$TMP/list.sig" ] || return 1
  { printf 'imperium-install-list-v1\n'; cat "$TMP/list"; } >"$TMP/message"
  signed_by_us "$TMP/message" "$TMP/list.sig"
}

is_new_enough() {
  local issued seen
  issued="$(awk '$1 == "issued" {print $2; exit}' "$1")"
  seen="$(sed -n 's/.*"issued_at":[[:space:]]*\([0-9]*\).*/\1/p' "$2" 2>/dev/null | head -n 1 || true)"
  [ "${issued:-0}" -ge "${seen:-0}" ]
}

newest() {
  local all stable
  all="$(awk '$1 == "release" {print $2}' "$1")"
  stable="$(printf '%s\n' "$all" | grep -v -e - || true)"
  printf '%s\n' "${stable:-$all}" | sort -V | tail -n 1
}

release_line() { awk -v v="$2" '($1 == "release" || $1 == "withdrawn") && $2 == v {print; exit}' "$1"; }
field() { printf '%s\n' "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -n 1; }

get_imperiumd() {
  local version line tag want
  can_check || fail "OpenSSL 3 or newer is needed to check that the download is genuine. Install openssl and run the command again. Nothing was installed."
  curl -fsSL --retry 3 -o "$TMP/index.json" "$INDEX_URL" || fail "could not download the signed list of releases."
  open_list "$TMP/index.json" || fail "the list of releases is not signed by Imperium. Nothing was installed. If this machine runs in FIPS mode, its OpenSSL can not check Ed25519 signatures."
  is_new_enough "$TMP/list" "$SEEN" || fail "the list of releases is older than one this machine has seen before. Nothing was installed. Try again later."
  version="${IMPERIUM_VERSION:-}"
  version="${version#v}"
  [ -n "$version" ] || version="$(newest "$TMP/list")"
  line="$(release_line "$TMP/list" "$version")"
  case "$line" in
    release\ *) ;;
    withdrawn\ *) fail "imperiumd $version was withdrawn. Pick another version with IMPERIUM_VERSION." ;;
    *) fail "imperiumd ${version:-(none)} is not in the signed list of releases. Nothing was installed." ;;
  esac
  want="$(field "linux-$ARCH" "$line")"
  [ -n "$want" ] || fail "imperiumd $version was published without a build for $ARCH."
  tag="$(field daemon "$line")"
  tag="${tag:-v$version}"
  curl -fsSL --retry 3 -o "$TMP/imperiumd" "$RELEASES/$tag/imperiumd-$tag-linux-$ARCH" || fail "could not download imperiumd $version."
  [ "$(sha256sum "$TMP/imperiumd" | awk '{print $1}')" = "$want" ] || fail "the download is not the file that was released. Nothing was installed."
  chmod 0755 "$TMP/imperiumd"
  "$TMP/imperiumd" wings --help >/dev/null 2>&1 || fail "imperiumd $version can not move machines from Wings yet. Use a newer version."
}

main() {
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
    TMP="$(mktemp -d)"
    trap 'rm -rf -- "$TMP"' EXIT
    get_imperiumd
    if [ "$1" = check ]; then
      "$TMP/imperiumd" wings "$@"
      exit
    fi
    install -m 0755 "$TMP/imperiumd" "$BIN"
  fi

  "$BIN" wings "$@"
}

if [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
  main "$@"
fi
