#!/usr/bin/env bash
# Claude Code Stop hook: before a session hands work back, the regression gates must hold on
# the working tree (docs/design/regression-gates.md). Exit 2 sends the findings back to the
# agent, so writing the missing tests is part of finishing, not something CI finds later.
# Fast checks only (registry, ratchets); coverage floors and suites still run in CI.
# A second stop in a row is let through (stop_hook_active) so a session can never loop; the
# agent must then tell the user what is missing, and CI's required check still blocks the merge.
set -uo pipefail
root="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"
cd "$root" || exit 0
input="$(cat)"
active="$(jq -r '.stop_hook_active // false' <<<"$input" 2>/dev/null)"
base="$(scripts/base-ref.sh 2>/dev/null)"
[[ -n "$base" ]] || exit 0 # no base to compare with (e.g. no origin/main): nothing to judge
# Nothing changed against the base: nothing to check.
[[ -z "$(git diff --name-only "$base"; git ls-files --others --exclude-standard)" ]] && exit 0
out="$( { scripts/check-components.sh; RATCHET_WORKTREE=1 scripts/check-ratchets.sh; } 2>&1)" && exit 0
findings="$(grep -E '^(FAIL|       )' <<<"$out")"
if [[ "$active" == true ]]; then
  echo "Regression gates still failing; tell the user exactly what is missing:" >&2
  echo "$findings" >&2
  exit 0
fi
{
  echo "Regression gates fail on your changes (.claude/skills/regression-tests/SKILL.md):"
  echo "$findings"
  echo "Add the missing tests / test/components.json entries now. If a test is truly impossible,"
  echo "put 'Regression-Test: none - <reason>' in the commit message and tell the user why."
} >&2
exit 2
