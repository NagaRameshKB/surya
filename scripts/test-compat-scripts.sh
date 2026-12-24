#!/usr/bin/env bash
# Offline tests for the nightly compatibility suite's scripts and workflow (OSS-04): the matrix
# never hides a failure, hostile text stays text, one issue is opened or updated, results go to
# their own branch, and no job holds both provider keys and third-party servers.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

suite() { # <file> <status> [name] [note]
  jq -n --arg s "$2" --arg n "${3:-Server}" --arg note "${4:-}" '{suite: "x", date: "2026-12-22", checks: ["Read", "Write"],
    rows: [{name: $n, version: "1.0", checks: {Read: {status: "pass"}, Write: {status: $s, note: $note}}}]}' > "$1"
}
fresh() { rm -rf "$tmp/in" "$tmp/out"; mkdir -p "$tmp/in"; suite "$tmp/in/llm.json" not_run Model "no key"; suite "$tmp/in/llm-local.json" pass_on_retry; suite "$tmp/in/llm-vllm.json" pass vLLM; suite "$tmp/in/mcp.json" pass; }
report() { scripts/compat-report.sh "$tmp/in" "$tmp/out" 2>&1; }

echo "== matrix"
fresh
[[ "$(report)" == "compat-report: 0 failed checks" ]] && ok "pass, retry and not run are no failures" || ko "report: $(report)"
grep -q '⚪ not run' "$tmp/out/README.md" && grep -q '✅ pass on retry' "$tmp/out/README.md" && grep -q 'Last run: 2026-12-22' "$tmp/out/README.md" &&
  ok "the table shows each status and the date" || ko "table: $(cat "$tmp/out/README.md")"
python3 -c 'import sys, xml.dom.minidom as m; m.parse(sys.argv[1])' "$tmp/out/compat.svg" && grep -q 'last run 2026-12-22' "$tmp/out/compat.svg" &&
  ok "the picture is well-formed and dated" || ko "bad SVG"
[[ "$(jq -r '[.suites[] | .suite + ":" + (.rows | length | tostring)] | join(" ")' "$tmp/out/compat.json")" == "llm:1 llm-local:2 mcp:1" ]] &&
  ok "the local model servers share a table" || ko "tables: $(cat "$tmp/out/README.md")"
rm "$tmp/in/llm-vllm.json"
[[ "$(report)" == *": 1 failed checks" ]] && grep -q 'The llm-vllm tests' "$tmp/out/README.md" && ok "a lost vLLM run is a failure" || ko "lost vLLM run hidden"
fresh
suite "$tmp/in/mcp.json" fail
[[ "$(report)" == *": 1 failed checks" ]] && ok "a failed check is counted" || ko "failed check lost"
rm "$tmp/in/mcp.json"
[[ "$(report)" == *": 1 failed checks" ]] && grep -q 'left no results' "$tmp/out/compat.json" && ok "a missing result file is a failure" || ko "missing file hidden"
suite "$tmp/in/mcp.json" excellent
[[ "$(report)" == *": 1 failed checks" ]] && grep -q 'malformed' "$tmp/out/compat.json" && ok "an unknown status is a failure" || ko "unknown status accepted"
fresh
[[ "$(JOB_RESULTS='llm=success llm-local=success mcp=failure' report)" == *": 1 failed checks" ]] &&
  ok "a failed job without a failed check is a failure" || ko "failed job hidden"

echo "== hostile text"
fresh
evil='</text><script>alert(1)</script> | [x](https://evil.example) @someone `id` www.evil.example'
suite "$tmp/in/mcp.json" fail "$evil" "$evil"
report >/dev/null
! grep -qE '<script|evil\.example|@someone|\]\(https://evil' "$tmp/out/README.md" "$tmp/out/compat.svg" &&
  python3 -c 'import sys, xml.dom.minidom as m; m.parse(sys.argv[1])' "$tmp/out/compat.svg" &&
  ok "no markup, link or mention survives" || ko "hostile text reached the output"

echo "== issue"
mkdir -p "$tmp/bin"
cat > "$tmp/bin/gh" <<'G'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_LOG"
[[ "$1 $2" != "issue list" ]] || echo "${OPEN_ISSUE:-}"
G
chmod +x "$tmp/bin/gh"
export GH_LOG="$tmp/gh.log"
issue() { : > "$GH_LOG"; PATH="$tmp/bin:$PATH" scripts/compat-issue.sh "$tmp/out/compat.json" >/dev/null; }
issue
grep -q '^issue create --label compat' "$GH_LOG" && ok "a failure opens an issue" || ko "no issue: $(cat "$GH_LOG")"
[[ "$(grep -c '^```$' "$GH_LOG")" == 2 ]] && ! grep -q '`id`' "$GH_LOG" && ok "hostile text cannot leave the code block" || ko "code block broken"
OPEN_ISSUE=7 issue
grep -q '^issue comment 7' "$GH_LOG" && ! grep -q '^issue create' "$GH_LOG" && ok "an open issue is updated" || ko "issue not updated"
fresh; report >/dev/null; issue
[[ ! -s "$GH_LOG" ]] && ok "no failure, no issue" || ko "issue without a failure"

echo "== results branch"
git init -q --bare "$tmp/origin.git"
git init -q -b main "$tmp/repo"
g() { git -C "$tmp/repo" -c user.name=a -c user.email=a@b.invalid -c commit.gpgsign=false "$@"; }
g commit -q --allow-empty -m first && g remote add origin "$tmp/origin.git" && g push -q origin main
publish() { (cd "$tmp/repo" && GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false "$root/scripts/compat-publish.sh" "$tmp/out") 2>&1; }
main=$(g rev-parse main)
publish >/dev/null
echo changed >> "$tmp/out/README.md"
publish >/dev/null
o() { git -C "$tmp/origin.git" "$@"; }
[[ "$(o rev-list --count compat-results 2>/dev/null)" == 2 && "$(o ls-tree --name-only compat-results | tr '\n' ' ')" == "README.md compat.json compat.svg " ]] &&
  ok "results are added to compat-results" || ko "results branch: $(o log --oneline --all)"
[[ "$(o rev-parse main)" == "$main" ]] && ok "main is untouched" || ko "main changed"

echo "== workflow"
wf=.github/workflows/compat.yml
job() { awk -v j="  $1:" '$0 == j {on = 1; next} on && /^  [a-z]/ {exit} on' "$wf"; }
keyed="" servers=""
for j in $(awk '/^jobs:/{on = 1; next} on && /^  [a-z-]+:$/{gsub(/[ :]/, ""); print}' "$wf"); do
  job "$j" | grep -qE 'secrets\.|environment:' && keyed="$keyed$j "
  job "$j" | grep -qE 'compat-servers|compat-ollama|compat-vllm|COMPAT_SERVERS|docker|npm ' && servers="$servers$j "
  job "$j" | grep -qF "github.ref == 'refs/heads/main'" || ko "job $j is not limited to main"
done
[[ "$keyed" == "providers " && "$servers" == "local-models vllm mcp " ]] &&
  ok "provider keys and third-party servers never share a job" || ko "keys in [$keyed], servers in [$servers]"
[[ "$(sed -n '/^on:/,/^permissions:/p' "$wf" | grep -E '^  [a-z_]+:' | tr -d ' :\n')" == scheduleworkflow_dispatch ]] &&
  ok "no pull request can start it" || ko "unexpected trigger"
[[ "$(grep -c 'contents: write' "$wf")" == 1 ]] && job report | grep -q 'contents: write' && ok "only the report job can write" || ko "write permission outside report"
# [[ =~ ]] sees the whole output, so a second model name on its own line does not match.
[[ "$(scripts/compat-ollama.sh --print)" =~ ^ollama/ollama:[^[:space:]]+@sha256:[0-9a-f]{64}\ [a-z0-9.]+:[a-z0-9.]+$ ]] &&
  ok "Ollama runs from the pinned compose image" || ko "Ollama image or model not found"
[[ "$(scripts/compat-vllm.sh --print)" =~ ^vllm/vllm-openai-cpu:[^[:space:]]+@sha256:[0-9a-f]{64}\ [a-z0-9.-]+\ ai/qwen3@sha256:[0-9a-f]{64}\ (bfloat16|float32)$ ]] &&
  ok "vLLM and its model are pinned by digest" || ko "vLLM image or model not pinned"
printf 'flags\t: sse avx2 avx512f avx512dq\n' > "$tmp/new"; printf 'flags\t: sse avx2 fma\n' > "$tmp/old"
[[ "$(COMPAT_CPUINFO="$tmp/new" scripts/compat-vllm.sh --print)" == *" bfloat16" && "$(COMPAT_CPUINFO="$tmp/old" scripts/compat-vllm.sh --print)" == *" float32" ]] &&
  ok "vLLM uses float32 on a CPU without AVX-512" || ko "vLLM data type does not follow the CPU"
# Docker Hub answers with other bytes than the pinned ones: nothing may start.
mkdir -p "$tmp/hub"
cat > "$tmp/hub/curl" <<'C'
#!/usr/bin/env bash
while (( $# )); do [[ "$1" != -o ]] || { echo '{"layers": []}' > "$2"; exit 0; }; shift; done
echo '{"token": "t"}'
C
printf '#!/usr/bin/env bash\ntouch "%s"\n' "$tmp/hub/started" > "$tmp/hub/docker"
chmod +x "$tmp/hub/curl" "$tmp/hub/docker"
out=$(PATH="$tmp/hub:$PATH" COMPAT_VLLM_MODEL_DIR="$tmp/hub/model" scripts/compat-vllm.sh 2>&1)
[[ "$out" == *"does not match its digest"* && ! -e "$tmp/hub/started" ]] && ok "a changed model never starts" || ko "changed model accepted: $out"

echo "== servers are pinned"
s=test/compat/servers
jq -e '[.packages | to_entries[] | select(.key != "") | .value | select(.integrity == null or (.resolved | startswith("https://registry.npmjs.org/") | not))] == []' \
  "$s/package-lock.json" >/dev/null && ok "every npm package has a hash" || ko "npm package without a hash"
[[ "$(grep -cE '^[a-z0-9._-]+==' "$s/requirements.txt")" -gt 3 ]] && ! grep -vE '^( |#|$)' "$s/requirements.txt" | grep -qvE '==.*\\$' &&
  ok "every Python package has a version and a hash" || ko "unpinned Python package"
grep -q -- '--ignore-scripts' scripts/compat-servers.sh && grep -q -- '--require-hashes' scripts/compat-servers.sh &&
  ok "install scripts are off and hashes are required" || ko "compat-servers.sh installs unchecked code"

echo "compat script tests: $pass passed, $fail failed"
(( fail == 0 ))
