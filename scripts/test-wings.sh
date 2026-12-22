#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

die() { echo "not ok: $*" >&2; exit 1; }

source "$HERE/wings.sh"
if ! can_check; then
  echo "skipped, this OpenSSL can't sign with Ed25519"
  exit 0
fi
KEY="$(printf '%s' "$RELEASE_KEYS" | base64 -d | tail -c 32 | od -An -tx1 | tr -d ' \n')"
grep -q "$KEY" "$HERE/../crates/daemon-selfupdate/src/keys.rs" || die "the script and the daemon trust different keys"

openssl genpkey -algorithm ed25519 -out "$WORK/ours.pem"
openssl genpkey -algorithm ed25519 -out "$WORK/other.pem"
public() { openssl pkey -in "$1" -pubout | sed '/^-/d' | tr -d '\n'; }

sign() {
  { printf 'imperium-install-list-v1\n'; cat "$1"; } >"$WORK/to-sign"
  openssl pkeyutl -sign -inkey "$2" -rawin -in "$WORK/to-sign" -out "$WORK/signature"
  printf '{"payload":"e30=","signature":"e30=","list":"%s","list_signature":"%s"}' \
    "$(base64 <"$1" | tr -d '\n')" "$(base64 <"$WORK/signature" | tr -d '\n')"
}

mkdir -p "$WORK/www/v0.5.0" "$WORK/www/v0.5.0-beta.2.1"
printf '#!/bin/sh\necho genuine\n' >"$WORK/www/v0.5.0/imperiumd-v0.5.0-linux-amd64"
cp "$WORK/www/v0.5.0/imperiumd-v0.5.0-linux-amd64" "$WORK/www/v0.5.0-beta.2.1/imperiumd-v0.5.0-beta.2.1-linux-amd64"
SUM="$(sha256sum "$WORK/www/v0.5.0/imperiumd-v0.5.0-linux-amd64" | awk '{print $1}')"
cat >"$WORK/plain" <<EOF
issued 100
release 0.5.0 layout=1 linux-amd64=$SUM
release 0.5.0-beta.10 layout=1 linux-amd64=$SUM
release 0.5.0-beta.2 layout=1 daemon=v0.5.0-beta.2.1 linux-amd64=$SUM
release 0.4.0 layout=1 linux-arm64=$SUM
withdrawn 0.6.0 layout=1 linux-amd64=$SUM
EOF
sign "$WORK/plain" "$WORK/ours.pem" >"$WORK/good.json"
sign "$WORK/plain" "$WORK/other.pem" >"$WORK/foreign.json"
printf '{}' >"$WORK/empty.json"
OTHER="$(sed 's/0.5.0 /0.5.1 /' "$WORK/plain" | base64 | tr -d '\n')"
sed "s|\"list\":\"[^\"]*\"|\"list\":\"$OTHER\"|" "$WORK/good.json" >"$WORK/changed.json"

try() {
  (
    source "$HERE/wings.sh"
    RELEASE_KEYS="$(public "$WORK/ours.pem")"
    INDEX_URL="file://$WORK/$1.json"
    RELEASES="file://$WORK/www"
    IMPERIUM_VERSION="$2"
    SEEN="$WORK/seen.json"
    ARCH=amd64
    TMP="$WORK/tmp"
    rm -rf -- "$TMP"
    mkdir -p "$TMP"
    get_imperiumd
    "$TMP/imperiumd"
  ) 2>&1 || true
}

expect() { case "$1" in *"$2"*) ;; *) die "wanted '$2', got '$1'" ;; esac; }

expect "$(try good "")" genuine
expect "$(try good v0.5.0)" genuine
expect "$(try good 0.5.0-beta.2)" genuine
expect "$(try good 0.6.0)" "was withdrawn"
expect "$(try good 0.4.0)" "without a build for amd64"
expect "$(try good 9.9.9)" "not in the signed list"
expect "$(try foreign "")" "not signed by Imperium"
expect "$(try changed "")" "not signed by Imperium"
expect "$(try empty "")" "not signed by Imperium"
expect "$(try missing "")" "could not download the signed list"
echo '{"issued_at": 101}' >"$WORK/seen.json"
expect "$(try good "")" "older than one"
echo '{"issued_at": 100}' >"$WORK/seen.json"
expect "$(try good "")" genuine
printf '#!/bin/sh\necho another\n' >"$WORK/www/v0.5.0/imperiumd-v0.5.0-linux-amd64"
expect "$(try good "")" "not the file that was released"

(
  source "$HERE/wings.sh"
  [ "$(newest "$WORK/plain")" = 0.5.0 ] || die "a stable version comes first"
  grep -v '^release 0.5.0 \|^release 0.4' "$WORK/plain" >"$WORK/betas"
  [ "$(newest "$WORK/betas")" = 0.5.0-beta.10 ] || die "the newest beta comes first"
)
PIPED="$(bash -s -- <"$HERE/wings.sh" || true)"
expect "$PIPED" "Copy the command from Import"
echo "ok"
