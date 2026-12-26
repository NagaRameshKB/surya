#!/usr/bin/env bash
# Rule 24 structural limits: CLAUDE.md < 200 lines, AGENTS.md -> CLAUDE.md, source files < 300 lines.
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$root"
fail=0

n=$(wc -l < CLAUDE.md)
if (( n >= 200 )); then echo "FAIL CLAUDE.md has $n lines (limit < 200)"; fail=1; else echo "ok   CLAUDE.md $n lines"; fi

if [[ -L AGENTS.md && "$(readlink AGENTS.md)" == "CLAUDE.md" ]]; then
  echo "ok   AGENTS.md -> CLAUDE.md"
else
  echo "FAIL AGENTS.md must be a symlink to CLAUDE.md"; fail=1
fi

count=0
while IFS= read -r -d '' f; do
  count=$((count + 1))
  lines=$(wc -l < "$f")
  if (( lines >= 300 )); then echo "FAIL $f has $lines lines (limit < 300)"; fail=1; fi
done < <(find . \( -path ./.bin -o -path ./.git -o -path '*/node_modules' -o -path '*/.venv' -o -path ./build -o -path '*/gen' \) -prune -o \
  -type f \( -name '*.go' -o -name '*.rego' -o -name '*.sh' -o -name '*.ts' -o -name '*.tsx' -o -name '*.js' \
  -o -name '*.proto' -o -name '*.sql' -o -name '*.py' -o -name 'Makefile' -o -name '*.yml' -o -name '*.yaml' \) -print0)
echo "ok   scanned $count source files for the 300-line limit"
exit "$fail"
