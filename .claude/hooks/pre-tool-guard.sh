#!/usr/bin/env bash
# Claude Code PreToolUse hook (threats I5t, E6). Reads the hook JSON on stdin.
# Exit 2 blocks the tool call and returns stderr to the agent.
set -uo pipefail
root="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"
payload="$(cat)"
tool=$(jq -r '.tool_name // ""' <<<"$payload")

block() { echo "BLOCKED by .claude/hooks/pre-tool-guard.sh: $*" >&2; exit 2; }

if [[ "$tool" == "Bash" ]]; then
  cmd=$(jq -r '.tool_input.command // ""' <<<"$payload")
  [[ "$cmd" =~ (^|[[:space:]])--no-verify([[:space:]]|$) ]] && block "--no-verify bypasses repository hooks"
  [[ "$cmd" =~ git[[:space:]]+push.*(--force|[[:space:]]-f([[:space:]]|$)) ]] && block "force-push is not allowed from agents"
  [[ "$cmd" =~ git[[:space:]]+config.*core\.hooksPath ]] && block "changing core.hooksPath disables hooks"
  exit 0
fi

path=$(jq -r '.tool_input.file_path // .tool_input.notebook_path // ""' <<<"$payload")
text=$(jq -r '[.tool_input.content, .tool_input.new_string, (.tool_input.edits[]?.new_string)]
  | map(select(. != null)) | join("\n")' <<<"$payload")
base="${path##*/}"

case "$base" in
  .env.example | .env.sample) ;;
  .env | .env.* | *.pem | *.key | *.p12 | *.pfx | *.jks | id_rsa* | id_ed25519* | credentials.json | *.kubeconfig)
    block "refusing to write credential-bearing file '$path' (use the Secret Broker / leases, Rule 7)" ;;
esac

patterns=(
  'AKIA[0-9A-Z]{16}'
  '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----'
  'gh[pousr]_[A-Za-z0-9]{36,}'
  'github_pat_[A-Za-z0-9_]{40,}'
  'xox[abprs]-[A-Za-z0-9-]{10,}'
  'sk-ant-[A-Za-z0-9_-]{20,}'
  'sk-(proj-)?[A-Za-z0-9]{32,}'
  'AIza[0-9A-Za-z_-]{35}'
  '(postgres|postgresql|mysql|mongodb)://[^:/[:space:]]+:[^@[:space:]]{3,}@'
)
for p in "${patterns[@]}"; do
  if grep -Eq -- "$p" <<<"$text"; then block "content matches secret pattern /$p/ in '$path'"; fi
done

if [[ -x "$root/.bin/gitleaks" && -n "$text" ]]; then
  if ! printf '%s' "$text" | "$root/.bin/gitleaks" stdin --no-banner --redact -c "$root/.gitleaks.toml" \
    --log-level error >/dev/null 2>&1; then
    block "gitleaks detected a secret in content for '$path'"
  fi
fi
exit 0
