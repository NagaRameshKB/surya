#!/usr/bin/env bash
# Runs a test suite if it exists, otherwise reports PENDING(<milestone>) explicitly.
# Usage: scripts/suite.sh <name> <milestone> <dir> <command...>
# A suite becomes active automatically once <dir> contains *_test.go files; it can never
# silently pass after that point because the real command's exit code is returned.
set -euo pipefail
name="$1" ms="$2" dir="$3"
shift 3
if find "$dir" -name '*_test.go' -print -quit 2>/dev/null | grep -q .; then
  echo "== $name"
  exec "$@"
fi
# Every milestone up to COMPLETED_MILESTONE (M6, the last) is approved: its suites must exist.
# An empty or deleted suite dir for one of them is a failure, never a quiet PENDING.
completed="${COMPLETED_MILESTONE:-6}"
if [[ "$ms" =~ ^M([0-9]+)$ ]] && (( BASH_REMATCH[1] <= completed )); then
  echo "FAIL $name: suite for completed milestone $ms has no tests in $dir"
  exit 1
fi
echo "PENDING($ms) $name: no suite in $dir yet — not counted as a pass"
