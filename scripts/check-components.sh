#!/usr/bin/env bash
# Every component is registered in test/components.json with the suites that cover it
# (docs/design/regression-gates.md). Usage: scripts/check-components.sh [repo-root]
#   dependencies  every third-party compose service (+ the IdP) needs >= 1 chaos test
#   binaries      every cmd/<bin>; one that runs as a compose service needs chaos AND dast tests;
#                 one whose image the quick-start overlay runs also needs quickstart tests
#   quick start   every third-party service of deploy/compose/compose.quickstart.yaml (Dex)
#                 needs >= 1 quickstart-suite outage test (test/quickstart, Docker)
#   modules       every internal/<module> (helpers excepted) needs >= 1 out-of-unit suite test
#   policies      every policy/rego/**/x.rego has a sibling x_test.rego
# A named test must exist as `func Name(` in its suite. A "gap" entry (existing debt) is only
# accepted when the same entry is already a gap on the base commit (scripts/base-ref.sh):
# new components cannot start as gaps, and gaps can be closed but never added.
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$root"
m=test/components.json
fail=0
ko() { echo "FAIL $1"; fail=1; }
jq -e . "$m" >/dev/null || { echo "FAIL $m is not valid JSON"; exit 1; }

base_json=""
if [[ -z "${COMPONENTS_BASE_JSON:-}" ]]; then
  base="$(scripts/base-ref.sh 2>/dev/null || true)"
  # Bootstrap: when the base has no registry yet, its gaps are the recorded starting debt.
  [[ -n "$base" ]] && base_json="$(git show "$base:$m" 2>/dev/null || cat "$m")"
else
  base_json="$(cat "$COMPONENTS_BASE_JSON")"
fi
[[ -n "$base_json" ]] || { echo "FAIL no base commit to compare gaps against: fetch origin/main or set BASE_REF"; exit 1; }

# check <section> <name> <required-suites (space separated, "any" = at least one)>
check() {
  local sec="$1" name="$2" need="$3" e suites s t dir n=0
  e="$(jq -c --arg s "$sec" --arg n "$name" '.[$s][$n] // empty' "$m")"
  if [[ -z "$e" ]]; then ko "$sec/$name has no entry in $m (add the suites that cover it)"; return; fi
  if jq -e 'has("gap")' <<<"$e" >/dev/null; then
    if jq -e --arg s "$sec" --arg n "$name" '.[$s][$n] | has("gap")' <<<"$base_json" >/dev/null 2>&1; then
      echo "debt $sec/$name: $(jq -r .gap <<<"$e")"
    else ko "$sec/$name is a new gap: new or covered components must name real suite tests"; fi
    return
  fi
  suites="$(jq -r 'keys[]' <<<"$e")"
  for s in $suites; do
    dir="$(jq -r --arg s "$s" '.suites[$s] // empty' "$m")"
    [[ -n "$dir" ]] || { ko "$sec/$name: unknown suite $s"; continue; }
    for t in $(jq -r --arg s "$s" '.[$s][]' <<<"$e"); do
      if grep -rqE "^func $t\(" "$dir" --include='*_test.go'; then n=$((n + 1))
      else ko "$sec/$name: $s test $t not found in $dir"; fi
    done
  done
  if [[ "$need" == any ]]; then
    (( n > 0 )) || ko "$sec/$name names no suite test"
  else
    for s in $need; do grep -qx "$s" <<<"$suites" || ko "$sec/$name needs $s tests"; done
  fi
}

compose=deploy/compose/compose.yaml
quick=deploy/compose/compose.quickstart.yaml
svc_image() { awk -v s="  $1:" '$0 == s { f = 1; next } f && /^  [a-z]/ { exit } f && /image:/ { print; exit }' "${2:-$compose}"; }
svc_names() { awk '/^services:/ { f = 1; next } f && /^[a-z]/ { exit } f && /^  [a-z][a-z0-9-]*:$/ { sub(":", ""); print $1 }' "$1"; }
services="$(svc_names "$compose")"
for s in $services; do
  if svc_image "$s" | grep -q SURYA_REGISTRY; then continue; fi # first-party: a binary below
  check dependencies "$s" chaos
done
check dependencies idp chaos
if [[ -f "$quick" ]]; then
  for s in $(svc_names "$quick"); do
    img="$(svc_image "$s" "$quick")"
    [[ -n "$img" && "$img" != *SURYA_REGISTRY* ]] || continue # first-party or an override: binaries below
    check dependencies "$s" quickstart
  done
fi

for b in cmd/*/; do
  b="$(basename "$b")"
  need=any
  grep -qx "$b" <<<"$services" && need="chaos dast"
  if [[ -f "$quick" ]] && grep -qE "/$b:\\$\\{" "$quick"; then need="${need/any/} quickstart"; fi
  check binaries "$b" "$need"
done

helpers="$(jq -r '.helpers[]' "$m")"
for d in internal/*/; do
  d="$(basename "$d")"
  grep -qx "$d" <<<"$helpers" || check modules "$d" any
done

while IFS= read -r p; do
  [[ -f "${p%.rego}_test.rego" ]] || ko "$p has no ${p%.rego}_test.rego"
done < <(find policy/rego -name '*.rego' ! -name '*_test.rego' | sort)

(( fail == 0 )) && echo "ok   every dependency, binary, module and policy is registered with its suites"
exit "$fail"
