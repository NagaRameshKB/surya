#!/usr/bin/env bash
# Per-package coverage floors (docs/design/regression-gates.md). Runs after the global >= 85%
# gate in scripts/coverage-gate.sh and never replaces it.
#   scripts/coverage-packages.sh <coverprofile> [floors-file]          check
#   scripts/coverage-packages.sh --update <coverprofile> [floors-file] raise floors, never lower
# Rules: a package listed in the floors file may not fall below its floor; a package that is not
# listed (a new package) needs >= NEW_PKG_MIN (85) on its own and its floor committed; a package with statements and no
# test files shows 0% and fails. Floors are whole percentages rounded down and only move up
# (scripts/check-ratchets.sh checks it). Timing-dependent code makes coverage vary between runs,
# so a package fails when it is more than its noise band (default NOISE=1 point, or the optional
# third column of the floors file, set from measured variance) below its floor.
set -euo pipefail
update=0
[[ "${1:-}" == "--update" ]] && { update=1; shift; }
profile="$1" floors="${2:-$(dirname "$0")/coverage-floors.txt}" min="${NEW_PKG_MIN:-85}" noise="${NOISE:-1}"
# Test helpers are not product code (same list as scripts/coverage-gate.sh, plus tlspolicy/tlstest).
helpers='/internal/(test(pg|oidc|nats)|registry/regtest|killswitch/kstest|tlspolicy/tlstest)/'
current="$(mktemp)"
trap 'rm -f "$current"' EXIT
# Profile line: <pkg>/<file>:<range> <stmts> <count>. A block can appear more than once; keep
# the highest count (as go tool cover does), then sum statements per package.
tail -n +2 "$profile" | grep -vE "$helpers" | awk '
  { split($1, a, ":"); key = $1; f = a[1]; sub(/\/[^\/]*$/, "", f)
    pkg[key] = f; st[key] = $2; if (!(key in c) || $3 > c[key]) c[key] = $3 }
  END { for (k in pkg) { tot[pkg[k]] += st[k]; if (c[k] > 0) cov[pkg[k]] += st[k] }
        for (p in tot) printf "%s %.1f\n", p, (tot[p] ? 100 * cov[p] / tot[p] : 100) }' | sort > "$current"
[[ -s "$current" ]] || { echo "FAIL per-package coverage: no packages in $profile"; exit 1; }

if (( update )); then
  out="$(mktemp)"
  awk 'NR == FNR { if ($1 !~ /^#/ && NF >= 2) { old[$1] = $2; band[$1] = $3 }; next }
       { f = int($2); if (($1 in old) && old[$1] > f) f = old[$1]
         printf "%s %d%s\n", $1, f, (band[$1] != "" ? " " band[$1] : "") }' \
    "$floors" "$current" > "$out"
  { grep '^#' "$floors" || true; cat "$out"; } > "$floors.new" && mv "$floors.new" "$floors" && rm -f "$out"
  echo "ok   floors written to $floors ($(wc -l < "$current") packages; none lowered)"
  exit 0
fi

fail=0
while read -r pkg cov; do
  floor="" band=""
  read -r floor band < <(awk -v p="$pkg" -v n="$noise" '$1 == p { print $2, ($3 != "" ? $3 : n) }' "$floors") || true
  if [[ -n "${floor:-}" ]]; then
    if awk -v c="$cov" -v f="$floor" -v b="$band" 'BEGIN { exit !(c + b < f + 0) }'; then
      echo "FAIL $pkg coverage ${cov}% dropped below its floor ${floor}% (noise band ${band})"; fail=1
    fi
  elif awk -v c="$cov" -v m="$min" 'BEGIN { exit !(c + 0 < m + 0) }'; then
    echo "FAIL $pkg (new package) coverage ${cov}% (< ${min}%); add tests, then make coverage-floors"; fail=1
  else
    echo "FAIL $pkg (new package) ${cov}% has no floor: run make coverage-floors and commit"; fail=1
    echo "     (or add the line: $pkg ${cov%.*})"
  fi
done < "$current"
(( fail == 0 )) && echo "ok   per-package coverage: $(wc -l < "$current") packages at or above their floors"
exit "$fail"
