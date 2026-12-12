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
echo "PENDING($ms) $name: no suite in $dir yet — not counted as a pass"
