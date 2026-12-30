#!/usr/bin/env bash
# Tests scripts/release-plan.sh: which push publishes a release (part of make test-tooling).
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }

echo "== release plan: automatic patch release only after a Dependabot change"
rp="$tmp/rp" && mkdir -p "$rp" && (cd "$rp" && git init -q && git -c user.name=a -c user.email=a@b commit -q --allow-empty -m a && git tag v1.0.0)
plan() { (cd "$rp" && EVENT=$1 REF=$2 INPUT_VERSION=${3:-} "$root/scripts/release-plan.sh" 2>/dev/null) | tr '\n' ' '; }
[[ "$(plan push refs/heads/main)" == "release=false "* ]] && ok "no release without a dependency update" || ko "released without a dependency update"
(cd "$rp" && git -c user.name='dependabot[bot]' -c user.email=d@b commit -q --allow-empty -m bump)
[[ "$(plan push refs/heads/main)" == "release=true version=v1.0.1 "* ]] && ok "Dependabot change -> patch release v1.0.1" || ko "no patch release after Dependabot: $(plan push refs/heads/main)"
# A history longer than a pipe buffer (64 KiB), with the bump on top: every push must see it.
(cd "$rp" && git checkout -q -b long v1.0.0 && n=$(printf 'n%.0s' {1..5000}) &&
  for _ in {1..30}; do git -c user.name="$n" -c user.email=a@b commit -q --allow-empty -m a; done &&
  git -c user.name='not dependabot[bot]' -c user.email=n@b commit -q --allow-empty -m a)
[[ "$(plan push refs/heads/main)" == "release=false "* ]] && ok "another author is not Dependabot" || ko "released for another author"
(cd "$rp" && git -c user.name='dependabot[bot]' -c user.email=d@b commit -q --allow-empty -m bump)
[[ "$(plan push refs/heads/main)" == "release=true version=v1.0.1 "* ]] && ok "Dependabot change found in a long history" || ko "Dependabot change missed in a long history: $(plan push refs/heads/main)"
mkdir -p "$rp/docs/releases" && touch "$rp/docs/releases/v1.0.0.md" "$rp/docs/releases/v1.1.0.md"
[[ "$(plan push refs/heads/main)" == *"release=false "*"v1.1.0 is prepared"* ]] && ok "no patch release while v1.1.0 is prepared" || ko "patch release published over a prepared v1.1.0: $(plan push refs/heads/main)"
[[ "$(plan workflow_dispatch "" v1.1.0)" == "release=true version=v1.1.0 "* ]] && ok "the prepared release goes out by hand" || ko "prepared release refused"
(cd "$rp" && git tag v1.1.0 && git -c user.name='dependabot[bot]' -c user.email=d@b commit -q --allow-empty -m bump)
[[ "$(plan push refs/heads/main)" == "release=true version=v1.1.1 "* ]] && ok "patch releases go on from v1.1.0 once it is out" || ko "no patch release after v1.1.0: $(plan push refs/heads/main)"
[[ -z "$(plan workflow_dispatch "" v1.0.0)" ]] && ok "manual release refuses an existing tag" || ko "manual release reused a tag"
[[ "$(plan push refs/tags/v1.x)" == "release=false "* ]] && ok "non-semver tag not released" || ko "non-semver tag released"

echo "release plan tests: $pass passed, $fail failed"
(( fail == 0 ))
