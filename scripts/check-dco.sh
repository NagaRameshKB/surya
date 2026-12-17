#!/usr/bin/env bash
# DCO check (docs/design/contributor-onramp.md, decision 3). Every non-merge commit in
# <base>..<head> must carry "Signed-off-by: <author name> <author email>". Pull requests opened
# by a maintainer listed in MAINTAINERS.md, or by Dependabot, are exempt.
#   scripts/check-dco.sh <base-sha> <head-sha> <pr-author-login>
# Reads commit metadata only; it never runs code from the pull request.
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: check-dco.sh <base> <head> <pr-author-login>" >&2; exit 2; }
base="$1" head="$2" author="$3"
root="$(cd "$(dirname "$0")/.." && pwd)"
maintainers="${DCO_MAINTAINERS_FILE:-$root/MAINTAINERS.md}"

lc() { tr '[:upper:]' '[:lower:]'; }
login="$(lc <<<"$author")"
if [[ "$login" == "dependabot[bot]" ]]; then
  echo "dco: exempt (Dependabot)"; exit 0
fi
# Logins are the @handles in the GitHub column of MAINTAINERS.md's table.
if grep -E '^\|' "$maintainers" | grep -oE '@[A-Za-z0-9-]+' | tr -d '@' | lc | grep -qxF "$login"; then
  echo "dco: exempt (maintainer @$author)"; exit 0
fi

fail=0 n=0
while read -r sha; do
  [[ -z "$sha" ]] && continue
  n=$((n + 1))
  want="$(git log -1 --format='%an <%ae>' "$sha")"
  if git log -1 --format='%(trailers:key=Signed-off-by,valueonly,unfold)' "$sha" |
    awk -v w="$(lc <<<"$want")" '{ if (tolower($0) == w) f = 1 } END { exit !f }'; then
    continue
  fi
  echo "dco: ${sha:0:12} lacks 'Signed-off-by: $want' ($(git log -1 --format=%s "$sha"))"
  fail=$((fail + 1))
done < <(git rev-list --no-merges "$base..$head")

if ((fail > 0)); then
  echo "dco: $fail of $n commits are not signed off. Fix: git rebase --signoff $base && git push --force-with-lease"
  echo "     (CONTRIBUTING.md, section 4)"
  exit 1
fi
echo "dco: $n commits signed off"
