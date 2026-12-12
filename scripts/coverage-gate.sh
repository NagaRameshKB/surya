#!/usr/bin/env bash
# Rule 25: >= 85% statement coverage on core control/governance packages.
# Usage: scripts/coverage-gate.sh <coverprofile> [threshold]
set -euo pipefail
profile="$1" min="${2:-85}"
if [[ ! -s "$profile" ]] || [[ "$(wc -l < "$profile")" -le 1 ]]; then
  echo "PENDING(M1) coverage: no executable statements yet (M0 has package docs only)"
  exit 0
fi
# Test helpers (internal/testpg, testoidc, testnats, registry/regtest, killswitch/kstest) are not product code.
filtered="$(mktemp)"
trap 'rm -f "$filtered"' EXIT
grep -vE '/internal/(test(pg|oidc|nats)|registry/regtest|killswitch/kstest)/' "$profile" > "$filtered"
total=$(go tool cover -func="$filtered" | awk '/^total:/ {gsub("%","",$3); print $3}')
if awk -v t="$total" -v m="$min" 'BEGIN { exit !(t + 0 >= m + 0) }'; then
  echo "ok   coverage ${total}% (>= ${min}%)"
else
  echo "FAIL coverage ${total}% (< ${min}%)"
  exit 1
fi
