#!/usr/bin/env bash
set -euo pipefail

dist="$(cd "${1:-dist}" && pwd)"
test -s "$dist/manifest.json"
scratch="$(mktemp -d)"
publish="$scratch/release"
initial_branch=""
cleanup() {
  git worktree remove --force "$publish" 2>/dev/null || true
  if test -n "$initial_branch"; then
    git branch -D "$initial_branch" >/dev/null 2>&1 || true
  fi
  rmdir "$scratch" 2>/dev/null || true
}
trap cleanup EXIT

if test -n "$(git ls-remote --heads origin refs/heads/release)"; then
  if test "$(git rev-parse --is-shallow-repository)" = true; then
    git fetch --depth=1 origin release
  else
    git fetch origin release
  fi
  git worktree add --detach "$publish" FETCH_HEAD
else
  branch="surge-publish-${scratch##*/}"
  git worktree add --orphan -b "$branch" "$publish"
  initial_branch="$branch"
fi

rsync -a --delete --exclude=.git "$dist/" "$publish/"
git -C "$publish" add --all
if git -C "$publish" diff --cached --quiet; then
  echo "Generated files are unchanged."
  exit 0
fi

upstream_sha="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["upstream"]["sha"])' "$dist/manifest.json")"
git -C "$publish" -c user.name='github-actions[bot]' \
  -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
  commit -m "Sync MetaCubeX rules ${upstream_sha:0:12}"
git -C "$publish" push origin HEAD:refs/heads/release
