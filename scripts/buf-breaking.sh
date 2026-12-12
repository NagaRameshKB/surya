#!/usr/bin/env bash
# Breaking-change check for contracts/proto against the default branch. Until the default
# branch contains contracts, there is no baseline and this reports PENDING explicitly.
set -euo pipefail
base="${BUF_BASE_REF:-origin/main}"
if ! git rev-parse --verify -q "$base" >/dev/null; then
  echo "PENDING buf breaking: base ref $base not available (fetch it to enable)"
  exit 0
fi
if ! git ls-tree -r --name-only "$base" -- contracts/proto | grep -q '\.proto$'; then
  echo "PENDING buf breaking: $base has no contracts/proto yet — first contracts merge sets the baseline"
  exit 0
fi
# buf cannot clone SHA-256 object-format repositories, so compare against an exported tree.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git archive "$base" buf.yaml buf.gen.yaml contracts/proto | tar -x -C "$tmp"
buf breaking --against "$tmp"
echo "ok   buf breaking against $base"
