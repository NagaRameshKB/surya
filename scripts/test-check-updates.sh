#!/usr/bin/env bash
# Offline tests for scripts/check-updates.sh (issue #36): the Dockerfile build image is read
# behind FROM flags, and only tags with a published release asset count as upstream versions.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "== check-updates reads the pinned Go versions (issue #36)"
cur=$(scripts/check-updates.sh --current)
gm=$(sed -n 's/^go.mod //p' <<<"$cur") df=$(sed -n 's/^Dockerfile //p' <<<"$cur")
[[ "$df" =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]] && ok "Dockerfile build image tag parsed ($df)" ||
  ko "Dockerfile build image tag not parsed: '$df'"
[[ -n "$gm" && "$df" == "$gm" ]] && ok "Dockerfile build image matches go.mod toolchain" ||
  ko "Dockerfile build image '$df' != go.mod toolchain '$gm'"

echo "== check-updates ignores tags without a published release (issue #36)"
mkdir -p "$tmp/rel/v0.43.0" "$tmp/rel/v0.45.0" "$tmp/rel/v1.57.2" "$tmp/rel/v1.58.0"
touch "$tmp/rel/v0.43.0/regal" "$tmp/rel/v0.45.0/regal" "$tmp/rel/v1.57.2/syft_1.57.2.tgz" "$tmp/rel/v1.58.0/syft_1.58.0.tgz"
rl() { scripts/check-updates.sh --released-latest "$1" "$2" 2>/dev/null; }
got=$(printf 'v0.43.0\nv2.2.3\nv0.45.0\nv2.2.2\n' | rl "file://$tmp/rel/v0.43.0/regal" v0.43.0)
[[ "$got" == v0.45.0 ]] && ok "asset-less v2.2.x tags skipped, v0.45.0 found" || ko "release probe gave '$got', want v0.45.0"
got=$(printf 'v1.57.2\nv1.58.0\n' | rl "file://$tmp/rel/v1.57.2/syft_1.57.2.tgz" v1.57.2)
[[ "$got" == v1.58.0 ]] && ok "release probe rewrites the bare version in the asset name" || ko "syft probe gave '$got'"
printf 'v9.0.0\n' | rl "file://$tmp/rel/v9.9.9/x" v9.9.9 >/dev/null && ko "missing pinned asset must fail the lookup" ||
  ok "missing pinned asset fails the lookup"

echo "check-updates tests: $pass passed, $fail failed"
(( fail == 0 ))
