#!/usr/bin/env bash
# Commits the compatibility matrix to the data-only branch compat-results and pushes it.
#   scripts/compat-publish.sh <directory with README.md, compat.json, compat.svg>
# The branch shares no history with main, and nothing is ever pushed to main (OSS-04, D3).
set -euo pipefail
src=$(cd "${1:?directory}" && pwd)
branch=compat-results
tree=$(mktemp -d)
trap 'git worktree remove --force "$tree/w" 2>/dev/null || true; rm -rf "$tree"' EXIT
if git ls-remote --exit-code --heads origin "$branch" >/dev/null; then
  git fetch -q --depth 1 origin "$branch"
  git worktree add -q --detach "$tree/w" FETCH_HEAD
else
  git worktree add -q --orphan -b "$branch" "$tree/w"
fi
cd "$tree/w"
cp "$src/README.md" "$src/compat.json" "$src/compat.svg" .
git add README.md compat.json compat.svg
if git diff --cached --quiet; then echo "compat-publish: no change"; exit 0; fi
git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
  commit -q -m "Compatibility results $(date -u +%F)"
git push -q origin "HEAD:refs/heads/$branch"
echo "compat-publish: pushed to $branch"
