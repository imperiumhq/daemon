#!/usr/bin/env bash
set -euo pipefail

: "${TAG:?}" "${REPOSITORY:?}" "${GH_TOKEN:?}"
action=${ACTION:-publish}
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "error: $TAG is not a release tag" >&2; exit 1; }
work=${WORK:-work}
version=${TAG#v}
if [ "$action" = withdraw ] && [ -n "${WITHDRAW_VERSION:-}" ]; then version=${WITHDRAW_VERSION#v}; fi

die() { echo "error: $*" >&2; exit 1; }

rm -rf "$work"
mkdir -p "$work/daemon"

previous=none
if gh api "repos/$REPOSITORY/releases/tags/release-index" --jq .id >/dev/null 2>"$work/error"; then
  [ "${FIRST_LIST:-false}" = false ] || die "a release list exists already, so this can not be the first one"
  gh release download release-index --repo "$REPOSITORY" --pattern index.json --dir "$work/previous"
  previous=$(sha256sum "$work/previous/index.json" | cut -d' ' -f1)
elif ! grep -q 'HTTP 404' "$work/error"; then
  cat "$work/error" >&2
  die "GitHub did not say whether a release list exists. Try again later."
elif [ "${FIRST_LIST:-false}" != true ]; then
  die "there is no release list. If this is really the first one, run this again with first_list on."
fi

if [ "$action" = withdraw ]; then
  [ "$previous" != none ] || die "there is no list to withdraw from"
  [ -n "${WHY:-}" ] || die "say why $version is withdrawn"
  jq -cnS --arg action withdraw --arg version "$version" --arg why "$WHY" --arg previous "$previous" '$ARGS.named'
  exit 0
fi

image() {
  part=$1
  repo=imperiumhq/$part
  name=ghcr.io/$repo
  commit=$(gh api "repos/$repo/commits/refs/tags/$TAG" --jq .sha)
  gh release download "$TAG" --repo "$repo" --pattern image.json --dir "$work/$part"
  jq -e --arg v "$version" --arg i "$name" '.version == $v and .image == $i' "$work/$part/image.json" >/dev/null || die "image.json of $repo is for something else"
  said=$(jq -er .digest "$work/$part/image.json")
  digest=$(docker buildx imagetools inspect "$name:$version" --format '{{.Manifest.Digest}}')
  [ "$said" = "$digest" ] || die "$name:$version is $digest in the registry, but its release says $said"
  gh attestation verify "oci://$name@$digest" \
    --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --signer-digest "$commit" \
    --source-ref "refs/tags/$TAG" \
    --source-digest "$commit" \
    --deny-self-hosted-runners \
    --format json >"$work/$part/attestation.json" || die "$name@$digest was not built by the release workflow of $repo at $TAG"
  run=$(jq -er '.[0].verificationResult.signature.certificate.runInvocationURI' "$work/$part/attestation.json")
  jq -cn --arg digest "$digest" --arg commit "$commit" --arg run "$run" '$ARGS.named'
}

gh release download "$TAG" --repo "$REPOSITORY" --dir "$work/daemon"
(cd "$work/daemon" && sha256sum -c SHA256SUMS >/dev/null) || die "the daemon's files do not match SHA256SUMS"
sum() { awk -v f="imperiumd-$TAG-linux-$1" '$2 == f {print $1}' "$work/daemon/SHA256SUMS"; }

api=$(image api)
panel=$(image panel)
daemon=$(jq -cn --arg commit "$(gh api "repos/$REPOSITORY/commits/refs/tags/$TAG" --jq .sha)" --arg amd64 "$(sum amd64)" --arg arm64 "$(sum arm64)" '$ARGS.named')

jq -cnS --arg action publish --arg version "$version" --arg min_from "${MIN_FROM:-}" --arg layout "${LAYOUT:-1}" --arg previous "$previous" \
  --argjson api "$api" --argjson panel "$panel" --argjson daemon "$daemon" '$ARGS.named'
