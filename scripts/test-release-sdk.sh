#!/usr/bin/env bash
# Tests for the Python package release: the tag picks the package and its PyPI environment, the
# versions must agree, and release-sdk.yml holds no stored credential (docs/design/client-adapters.md).
set -uo pipefail
cd "$(dirname "$0")/.."
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }
sp() { scripts/release-sdk-plan.sh "$1" 2>/dev/null | tr '\n' ' '; }
have=$(sed -n 's/^version = "\(.*\)"$/\1/p' sdk/python/surya-sdk/pyproject.toml | head -1)
[[ "$(sp "sdk-py/v$have")" == "dir=sdk/python/surya-sdk environment=pypi " ]] && ok "sdk-py tag -> surya-sdk from environment pypi" || ko "sdk-py tag: $(sp "sdk-py/v$have")"
[[ -z "$(sp sdk-py/v99.0.0)" ]] && ok "tag version other than the package's refused" || ko "mismatched sdk-py version released"
[[ -z "$(sp v1.0.0)" && -z "$(sp sdk-py/v1.x)" ]] && ok "unknown or non-semver tags refused" || ko "release-sdk accepted a bad tag"
f=.github/workflows/release-sdk.yml
grep -q 'id-token: write' "$f" && ! grep -qiE 'password|api[-_]token|secrets\.' "$f" && ok "release-sdk publishes by trusted publishing only" ||
  ko "release-sdk.yml uses a stored credential or lacks id-token"
echo "release-sdk tests: $pass passed, $fail failed"
(( fail == 0 ))
