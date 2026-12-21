#!/usr/bin/env bash
set -euo pipefail

apply=0
case ${1:-} in
  --apply) apply=1 ;;
  "") ;;
  *) echo "usage: scripts/protect-releases.sh [--apply]" >&2; exit 2 ;;
esac

REVIEWER=${REVIEWER:-$(gh api user --jq .login)}
REVIEWER_ID=$(gh api "users/$REVIEWER" --jq .id)

change() {
  echo "  $1"
  shift
  [ "$apply" = 1 ] || return 0
  "$@" >/dev/null
}

put_environment() {
  jq -n --argjson id "$REVIEWER_ID" '{
    reviewers: [{type: "User", id: $id}],
    prevent_self_review: false,
    deployment_branch_policy: {protected_branches: false, custom_branch_policies: true}
  }' | gh api -X PUT "repos/$1/environments/release" --input -
}

add_tag_policy() {
  gh api -X POST "repos/$1/environments/release/deployment-branch-policies" -f name='v*' -f type=tag
}

add_tag_rules() {
  jq -n '{
    name: "Protect release tags",
    target: "tag",
    enforcement: "active",
    conditions: {ref_name: {include: ["refs/tags/v*"], exclude: []}},
    bypass_actors: [{actor_type: "OrganizationAdmin", actor_id: 1, bypass_mode: "always"}],
    rules: [{type: "creation"}, {type: "update"}, {type: "deletion"}, {type: "non_fast_forward"}]
  }' | gh api -X POST "repos/$1/rulesets" --input -
}

tag_rules() {
  for id in $(gh api "repos/$1/rulesets" --jq '.[] | select(.target == "tag" and .enforcement == "active") | .id'); do
    gh api "repos/$1/rulesets/$id" --jq 'select((.conditions.ref_name.include | index("refs/tags/v*")) and ([.rules[].type] | contains(["creation", "update", "deletion"]))) | .id'
  done
}

for repo in imperiumhq/api imperiumhq/panel imperiumhq/daemon; do
  echo "$repo"
  if [ -n "$(tag_rules "$repo")" ]; then
    echo "  v* tags are protected already"
  else
    change "protect v* tags: only organization admins make, move or delete them" add_tag_rules "$repo"
  fi

  policies=$(gh api "repos/$repo/environments/release/deployment-branch-policies" --jq '[.branch_policies[] | "\(.type):\(.name)"] | join(",")' 2>/dev/null || true)
  reviewers=$(gh api "repos/$repo/environments/release" --jq '[.protection_rules[] | select(.type == "required_reviewers") | .reviewers[].reviewer.login] | join(",")' 2>/dev/null || true)
  if [ "$policies" = "tag:v*" ] && [ -n "$reviewers" ]; then
    echo "  the release environment waits for $reviewers and only runs for v* tags"
  else
    change "release environment: wait for $REVIEWER" put_environment "$repo"
    [ "$policies" = "tag:v*" ] || change "release environment: only v* tags" add_tag_policy "$repo"
  fi

  if [ "$repo" = imperiumhq/daemon ]; then
    echo "  releases stay replaceable: the release list is one file that is replaced. Every file here has a signature that is checked"
  elif [ "$(gh api "repos/$repo/immutable-releases" --jq .enabled)" = true ]; then
    echo "  releases can not be changed after they are out"
  else
    change "turn on immutable releases" gh api -X PUT "repos/$repo/immutable-releases"
  fi
done

if [ "$apply" = 1 ]; then echo "Done. Run it again to check."; else echo "Nothing was changed. Run it with --apply to make the changes above."; fi
