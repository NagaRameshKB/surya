#!/usr/bin/env bash
# Regression ratchets against the base commit (docs/design/regression-gates.md):
#   1. a change to product code (Go, Rego, console source, guard scripts) also changes a test,
#      unless the PR states why not: "Regression-Test: none - <reason>" in a commit message or
#      the PR description
#   2. per-package coverage floors only go up (a floor may go only with its package)
#   3. eval corpora only grow: no red-team / detection probe or pack eval case is removed
#   4. no out-of-unit suite (test/<suite>) loses a test function, unless the PR states
#      "Tests-Removed: <reason>"
# Fails closed when there is no base to compare with (fetch origin/main or set BASE_REF).
# RATCHET_WORKTREE=1 compares the working tree (uncommitted and untracked files included)
# instead of HEAD: the Claude Code Stop hook uses it before a session ends.
set -euo pipefail
cd "$(dirname "$0")/.."
base="$(scripts/base-ref.sh)"
[[ -n "$base" ]] || { echo "FAIL no base commit: fetch origin/main or set BASE_REF"; exit 1; }
fail=0
ko() { echo "FAIL $1"; fail=1; }
notes="$(git log --format=%B "$base..HEAD" 2>/dev/null || true)"
if [[ -n "${GITHUB_EVENT_PATH:-}" && -f "$GITHUB_EVENT_PATH" ]]; then
  notes+=$'\n'"$(jq -r '.pull_request.body // empty' "$GITHUB_EVENT_PATH" | tr -d '\r')"
fi
stated() { grep -E "^$1:[[:space:]]*\S" <<<"$notes" | grep -vE "^$1:[[:space:]]*<" | head -1; }
if [[ -n "${RATCHET_WORKTREE:-}" ]]; then
  changed="$(git diff --name-only --diff-filter=ACMR "$base"; git ls-files --others --exclude-standard)"
else changed="$(git diff --name-only --diff-filter=ACMR "$base" HEAD)"; fi

# 1. product change => test change
prod="$(grep -E '^(cmd|internal|contracts)/.*\.go$|^policy/rego/.*\.rego$|^web/src/|^scripts/.*\.sh$|^\.claude/hooks/|^deploy/airgap/.*\.sh$' <<<"$changed" |
  grep -vE '_test\.(go|rego)$|^internal/(test(pg|oidc|nats)|registry/regtest|killswitch/kstest|tlspolicy/tlstest)/' || true)"
tests="$(grep -E '_test\.(go|rego)$|^test/|^web/test/|^scripts/test-tooling\.sh$|corpus\.json$|^domain-packs/[^/]+/evals/' <<<"$changed" || true)"
if [[ -n "$prod" && -z "$tests" ]]; then
  if s="$(stated Regression-Test)" && [[ -n "$s" ]]; then echo "note product change without a test change; stated: $s"
  else ko "product code changed with no test change (add a regression test, or state 'Regression-Test: none - <reason>'):"
    sed 's/^/       /' <<<"$prod"; fi
else echo "ok   product changes come with test changes ($(grep -c . <<<"$prod" || true) product, $(grep -c . <<<"$tests" || true) test files)"; fi

# 2. coverage floors only go up
f=scripts/coverage-floors.txt
if git cat-file -e "$base:$f" 2>/dev/null; then
  while read -r pkg old _; do
    [[ -z "$pkg" || "$pkg" == \#* ]] && continue
    new="$(awk -v p="$pkg" '$1 == p { print $2 }' "$f")"
    dir="${pkg#github.com/NagaRameshKB/surya/}"
    if [[ -z "$new" ]]; then [[ -d "$dir" ]] && ko "coverage floor for $pkg removed while the package still exists"
    elif (( new < old )); then ko "coverage floor for $pkg lowered $old -> $new"; fi
  done < <(git show "$base:$f")
  echo "ok   coverage floors checked against base"
fi

# 3. eval corpora only grow
names() { # <rev-or-WORKTREE> <path>: probe / case names in a corpus or pack eval suite
  local src; if [[ "$1" == WORKTREE ]]; then src="$(cat "$2")"; else src="$(git show "$1:$2" 2>/dev/null)" || return 0; fi
  case "$2" in
    *.json) jq -r '[.. | objects | .name? | strings] | .[]' <<<"$src" | sort -u ;;
    *) grep -E '^\s*-\s*name:' <<<"$src" | sed -E 's/^\s*-\s*name:\s*//' | sort -u ;;
  esac
}
while IFS= read -r c; do
  [[ -z "$c" ]] && continue
  if [[ ! -f "$c" ]]; then ko "eval corpus $c deleted"; continue; fi
  gone="$(comm -23 <(names "$base" "$c") <(names WORKTREE "$c"))"
  [[ -z "$gone" ]] || ko "$c lost eval cases: $(tr '\n' ' ' <<<"$gone")"
done < <(git ls-tree -r --name-only "$base" -- internal domain-packs | grep -E '(^|/)corpus\.json$|^domain-packs/[^/]+/evals/[^/]+\.ya?ml$' || true)
echo "ok   eval corpora checked against base"

# 4. suites never lose tests silently
if [[ -z "$(stated Tests-Removed)" ]]; then
  # Go suites (func TestX) and Python suites (def test_x, e.g. test/sdk).
  names() { sed -E 's/^(func (Test[A-Za-z0-9_]+)|def (test_[A-Za-z0-9_]+)).*/\2\3/' | sort -u; }
  for d in test/*/; do
    old="$( (git grep -hE '^(func Test[A-Z]|def test_)' "$base" -- "$d" 2>/dev/null || true) | names)"
    now="$( (grep -rhE '^(func Test[A-Z]|def test_)' "$d" --include='*_test.go' --include='test_*.py' 2>/dev/null || true) | names)"
    gone="$(comm -23 <(echo "$old" | grep . || true) <(echo "$now" | grep . || true))"
    [[ -z "$gone" ]] || ko "$d lost tests: $(tr '\n' ' ' <<<"$gone")(state 'Tests-Removed: <reason>' if intended)"
  done
  echo "ok   suite tests checked against base"
else echo "note suite test removal stated: $(stated Tests-Removed)"; fi
exit "$fail"
