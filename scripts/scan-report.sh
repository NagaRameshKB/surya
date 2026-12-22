#!/usr/bin/env bash
# Files the daily security scan's findings as one GitHub issue (label security-scan): creates it,
# or comments on the open one, so a finding is never lost in a workflow log and never spams.
# Inputs (from .github/workflows/security-scan.yml): DEPS, COMPAT, IMAGES, UPDATES = step outcomes;
# build-{deps,compat,images,updates}.log; RUN_URL; GH_TOKEN (issues: write). Logs are trimmed to the
# finding lines; the full output stays in the run.
set -euo pipefail
label=security-scan
excerpt() { # <log> -> the lines that name a finding, at most 60
  [[ -f "$1" ]] || return 0
  grep -E 'Vulnerability #|GO-[0-9]{4}-|CVE-|GHSA-|HIGH|CRITICAL|outdated |lookup failed|unpinned' "$1" | head -60 || true
}
section() { # <title> <outcome> <log>
  [[ "$2" == failure ]] || return 0
  printf '\n### %s\n\n```\n%s\n```\n' "$1" "$(excerpt "$3")"
}
severity="updates available"
[[ "${DEPS:-}" == failure || "${COMPAT:-}" == failure || "${IMAGES:-}" == failure ]] && severity="vulnerabilities found"
body="Daily security scan: **${severity}**. Run: ${RUN_URL:-local}
$(section 'Go and npm dependencies' "${DEPS:-}" build-deps.log)
$(section 'Compatibility suite servers (never shipped)' "${COMPAT:-}" build-compat.log)
$(section 'Container images' "${IMAGES:-}" build-images.log)
$(section 'Pinned toolchain and tools' "${UPDATES:-}" build-updates.log)

Next steps: docs/runbooks/patching.md (critical: patched release within 48 h; high: 7 days)."
existing=$(gh issue list --label "$label" --state open --json number --jq '.[0].number // empty')
if [[ -n "$existing" ]]; then
  gh issue comment "$existing" --body "$body"
  echo "updated issue #$existing"
else
  gh issue create --label "$label" --title "Security scan: ${severity}" --body "$body"
fi
