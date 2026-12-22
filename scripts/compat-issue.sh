#!/usr/bin/env bash
# Files the failed checks of the nightly compatibility suite as one GitHub issue (label compat):
# creates it, or comments on the open one. Does nothing when nothing failed.
#   GH_TOKEN=… RUN_URL=… scripts/compat-issue.sh <compat.json from compat-report.sh>
# Texts come from third-party servers and providers, so they go into a code block without
# backticks, which GitHub does not read as Markdown, mentions or links.
set -euo pipefail
json=${1:?compat.json}
label=compat
failed=$(jq -r '.suites[].rows[] | .name as $n | .version as $v | .checks | to_entries[]
  | select(.value.status == "fail") | "\($n) \($v): \(.key): \(.value.note)" | gsub("[`[:cntrl:]]"; " ")' "$json")
if [[ -z "$failed" ]]; then echo "compat-issue: nothing failed"; exit 0; fi
body="The nightly compatibility suite failed. Run: ${RUN_URL:-local}

\`\`\`
$failed
\`\`\`

What to do: docs/runbooks/compatibility.md"
gh label create "$label" --force --color d93f0b --description "Nightly provider and MCP compatibility suite" >/dev/null
existing=$(gh issue list --label "$label" --state open --json number --jq '.[0].number // empty')
if [[ -n "$existing" ]]; then
  gh issue comment "$existing" --body "$body"
  echo "updated issue #$existing"
else
  gh issue create --label "$label" --title "Compatibility suite: $(wc -l <<<"$failed") failed checks" --body "$body"
fi
