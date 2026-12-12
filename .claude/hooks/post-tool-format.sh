#!/usr/bin/env bash
# Claude Code PostToolUse hook: format touched files and validate contract syntax.
# Exit 2 reports a problem back to the agent (the write already happened).
set -uo pipefail
root="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"
path=$(jq -r '.tool_input.file_path // ""')
[[ -z "$path" || ! -f "$path" ]] && exit 0

case "$path" in
  *.go) [[ -x "$root/.bin/gofumpt" ]] && "$root/.bin/gofumpt" -w "$path" ;;
  *.rego)
    if [[ -x "$root/.bin/opa" ]]; then
      "$root/.bin/opa" fmt -w "$path" || { echo "opa fmt failed for $path" >&2; exit 2; }
    fi ;;
  *.json)
    jq empty "$path" 2>/dev/null || { echo "invalid JSON: $path" >&2; exit 2; }
    if [[ "$path" == */contracts/jsonschema/* ]]; then
      jq -e 'has("$schema") and has("$id")' "$path" >/dev/null ||
        { echo "JSON Schema $path must declare \$schema and \$id" >&2; exit 2; }
    fi ;;
esac

lines=$(wc -l < "$path")
case "$path" in
  *.go | *.rego | *.sh | *.ts | *.tsx | *.proto | *.sql)
    if (( lines >= 300 )); then echo "$path has $lines lines: split it (Rule 24, < 300)" >&2; exit 2; fi ;;
esac
exit 0
