#!/usr/bin/env bash
# Tests for the soak runner's scripts and workflows (docs/design/horizontal-scale.md, section 8):
# who can start a soak, what the launch job sends to AWS, and how reports are collected. AWS and
# GitHub are replaced by stubs on PATH; nothing leaves this machine. Called by test-tooling.sh.
set -uo pipefail
cd "$(dirname "$0")/.."
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Triggers: a pull request or push must never start (or collect) a soak.
triggers() { awk '/^on:/{on=1; next} on && /^[^ ]/{exit} on && /^  [a-z_]+:/{sub(":.*", ""); print $1}' "$1" | sort | tr '\n' ' '; }
[[ "$(triggers .github/workflows/soak.yml)" == "workflow_dispatch " ]] \
  && ok "soak.yml starts only by hand" || ko "soak.yml has triggers: $(triggers .github/workflows/soak.yml)"
[[ "$(triggers .github/workflows/soak-collect.yml)" == "schedule workflow_dispatch " ]] \
  && ok "soak-collect.yml runs only on its schedule or by hand" || ko "soak-collect.yml has triggers: $(triggers .github/workflows/soak-collect.yml)"
grep -qx '    environment: soak' .github/workflows/soak.yml \
  && ok "the launch job runs in the approved soak environment" || ko "soak.yml launch job outside the soak environment"
grep -qx '    environment: soak-watch' .github/workflows/soak-collect.yml \
  && ok "the collect job runs in soak-watch" || ko "soak-collect.yml outside the soak-watch environment"
grep -q 'environment:${LaunchEnvironment}' deploy/aws/surya-soak.yaml && grep -q 'Default: soak$' deploy/aws/surya-soak.yaml \
  && ok "the launch role trusts the soak environment only" || ko "surya-soak.yaml launch role trust changed"
[[ $(grep -c "repo:\${GitHubRepositoryIds}:environment:" deploy/aws/surya-soak.yaml) == 2 ]] \
  && ok "both roles accept GitHub's immutable subject (owner@id/repo@id) as well" || ko "a role lacks the immutable subject format"
tpl_types=$(awk '/^  InstanceTypes:/{f=1} f && /Default:/{gsub(/[" ]/, "", $2); print $2; exit}' deploy/aws/surya-soak.yaml)
sh_types=$(sed -n 's/^types=(\(.*\)).*/\1/p' test/soak/launch.sh | tr ' ' ',')
[[ -n "$tpl_types" && "$tpl_types" == "$sh_types" ]] \
  && ok "launch.sh tries exactly the instance types the role allows" || ko "instance types differ: template $tpl_types, launch.sh $sh_types"

# launch.sh against a stub aws: input checks, rotation, spot vs on-demand.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/aws" <<'EOF'
#!/bin/bash
echo "$*" >>"$STUB_LOG"
n=$(wc -l <"$STUB_LOG")
if [[ "$1 $2" == "ec2 run-instances" ]]; then (( n >= ${STUB_OK_AT:-1} )) && echo i-0abc && exit 0; exit 1; fi
case "$1 $2" in
  "ec2 describe-instances") echo "${STUB_STRAY:-}" ;;
  "s3api list-objects-v2") if [[ "$*" == *progress.json* ]]; then echo "${STUB_PROGRESS:-None}"; else echo "${STUB_KEYS:-None}"; fi ;;
  "s3api head-object") exit "${STUB_HEAD:-0}" ;;
  "s3 cp") printf '%s' "$STUB_REPORT" >"$5" ;;
esac
EOF
cat >"$tmp/bin/gh" <<'EOF'
#!/bin/bash
echo "gh $*" >>"$STUB_LOG"
[[ "$2" == *"name=soak-report-${STUB_HAVE:-none}" ]] && echo 1 || echo 0
EOF
cat >"$tmp/bin/git" <<'EOF'
#!/bin/bash
[[ "$*" == "merge-base --is-ancestor $SOAK_COMMIT origin/main" ]] && exit "${STUB_ON_MAIN:-0}"
exit 9
EOF
chmod +x "$tmp/bin/aws" "$tmp/bin/gh" "$tmp/bin/git"
sha=$(printf '%064d' 7)
launch() {
  : >"$tmp/log"
  env PATH="$tmp/bin:$PATH" STUB_LOG="$tmp/log" SOAK_COMMIT="$sha" SOAK_HOURS=2 SOAK_ATTEMPT=1 SOAK_RUN=42 SOAK_BUCKET=b \
    SOAK_SUBNETS=subnet-a,subnet-b SOAK_SECURITY_GROUP=sg-1 AWS_REGION=us-east-1 GITHUB_STEP_SUMMARY=/dev/null "$@" \
    test/soak/launch.sh >/dev/null 2>&1
}
for bad in SOAK_COMMIT=main SOAK_HOURS=3 SOAK_ATTEMPT=0 STUB_ON_MAIN=1; do
  launch "$bad" && ko "launch.sh accepted $bad" || { [[ ! -s "$tmp/log" ]] && ok "launch.sh refuses $bad before calling AWS" || ko "launch.sh called AWS with $bad"; }
done
grep -q '^          fetch-depth: 0' .github/workflows/soak.yml \
  && ok "the launch job has main's history, to check the commit against" || ko "soak.yml checks out without history"
launch STUB_OK_AT=1
grep -qF 'LaunchTemplateName=surya-soak,Version=$Latest --instance-type m7i.xlarge' "$tmp/log" && grep -q 'SubnetId=subnet-a,Groups=sg-1' "$tmp/log" \
  && grep -q 'MarketType=spot' "$tmp/log" && ok "attempt 1: latest launch template version, first type and subnet, spot" || ko "attempt 1 launch: $(cat "$tmp/log")"
grep -q 'ResourceType=spot-instances-request' "$tmp/log" && ok "a spot launch tags its spot request" || ko "spot request untagged: $(cat "$tmp/log")"
launch STUB_OK_AT=2 SOAK_ATTEMPT=2
[[ "$(awk '{print $6, $8}' "$tmp/log" | tr '\n' ' ')" == *"m7a.xlarge DeviceIndex=0,SubnetId=subnet-b"*"m7a.xlarge DeviceIndex=0,SubnetId=subnet-a"* ]] \
  && ok "attempt 2 starts on the next type and zone, then tries the rest" || ko "attempt 2 rotation: $(cut -c1-120 "$tmp/log")"
launch SOAK_ON_DEMAND=true
! grep -q 'instance-market-options' "$tmp/log" && ok "on_demand launches without spot options" || ko "on_demand still asked for spot"
# EC2 refuses spot-request tags on an on-demand launch, from the request or the launch template.
! grep -q 'spot-instances-request' "$tmp/log" && ! grep -q 'ResourceType: spot-instances-request' deploy/aws/surya-soak.yaml \
  && ok "on_demand asks for no spot-request tags, and the launch template sets none" || ko "on_demand would tag a spot request"
launch STUB_OK_AT=99 && ko "launch.sh succeeded without capacity" || ok "launch.sh fails when no type has capacity anywhere"

# collect.sh against stubs: stray instances, the oldest uncollected report, outputs.
collect() {
  : >"$tmp/log"; : >"$tmp/out"
  env PATH="$tmp/bin:$PATH" STUB_LOG="$tmp/log" SOAK_BUCKET=b AWS_REGION=us-east-1 GITHUB_REPOSITORY=o/r OUT="$tmp/soak" \
    GITHUB_OUTPUT="$tmp/out" GITHUB_STEP_SUMMARY=/dev/null "$@" test/soak/collect.sh >"$tmp/stdout" 2>&1
}
rep='{"status":"interrupted","commit":"'"$sha"'","duration":"24h","host":{"instance_type":"m7i.xlarge","market":"spot"},"detail":"spot"}'
collect STUB_KEYS="soak-reports/7-a1/report.json soak-reports/9-a1/report.json" STUB_HAVE=7-a1 STUB_REPORT="$rep" STUB_STRAY="i-old"
grep -q 'terminate-instances --instance-ids i-old' "$tmp/log" && ok "collect terminates soak instances past 27 h" || ko "stray instance left running"
[[ "$(tr '\n' ' ' <"$tmp/out")" == "name=9-a1 status=interrupted attempt=1 commit=$sha hours=24 " ]] \
  && ok "collect takes the oldest report without an artifact and reports its outcome" || ko "collect outputs: $(tr '\n' ' ' <"$tmp/out")"
for field in commit status duration; do
  forged=$(jq -c --arg f "$field" '.status = "fail" | .[$f] += "\nstatus=interrupted\nattempt=1"' <<<"$rep")
  collect STUB_KEYS="soak-reports/9-a2/report.json" STUB_HAVE=none STUB_REPORT="$forged"
  [[ "$(tr '\n' ' ' <"$tmp/out")" == "name=9-a2 status=invalid attempt=2 commit= hours= " ]] \
    && ok "a report cannot add outputs through its $field" || ko "forged $field: $(tr '\n' ' ' <"$tmp/out")"
done
collect STUB_KEYS="soak-reports/7-a1/report.json" STUB_HAVE=7-a1
[[ "$(cat "$tmp/out")" == "name=" ]] && ok "collect skips reports already attached" || ko "collected twice: $(cat "$tmp/out")"
collect STUB_KEYS="soak-reports/../x/report.json" STUB_HAVE=none
[[ "$(cat "$tmp/out")" == "name=" ]] && ok "collect ignores unexpected report keys" || ko "collect took an unexpected key"
prog='{"status":"running","tallies":{"runs":{"ok":5,"failed":1}},"memory":{"surya-quickstart-surya-agentgw-1":[{"at":"t0","bytes":20000000},{"at":"t9","bytes":38000000}]},"events":["t3 restart x"]}'
collect STUB_KEYS="soak-reports/9-a1/report.json" STUB_HAVE=none STUB_REPORT="${prog/running/interrupted}" GITHUB_STEP_SUMMARY="$tmp/sum"
grep -q '| runs | 5 | 1 |' "$tmp/sum" && grep -q '38 MB at t9' "$tmp/sum" && grep -q 't3 restart x' "$tmp/sum" \
  && ok "an interrupted report shows its counts, memory and events so far" || ko "interrupted summary: $(cat "$tmp/sum")"
: >"$tmp/sum"
collect STUB_PROGRESS="soak-reports/12-a1/progress.json" STUB_HEAD=1 STUB_REPORT="$prog" GITHUB_STEP_SUMMARY="$tmp/sum"
grep -q 'Soak 12-a1: running' "$tmp/sum" && grep -q '| runs | 5 | 1 |' "$tmp/sum" && grep -q '38 MB at t9' "$tmp/stdout" && [[ "$(cat "$tmp/out")" == "name=" ]] \
  && ok "with no new report, collect shows a running soak's hourly progress (summary and log)" || ko "running progress: $(cat "$tmp/sum")"
: >"$tmp/sum"
collect STUB_PROGRESS="soak-reports/12-a1/progress.json" STUB_HEAD=0 STUB_REPORT="$prog" GITHUB_STEP_SUMMARY="$tmp/sum"
! grep -q running "$tmp/sum" && ok "a finished soak's progress is not shown as running" || ko "finished soak shown as running"

# bootstrap.sh's stub report keeps the soak's progress (an interrupted run still shows its counts).
(
  eval "$(sed -n '/^stub() {/,/^}/p' test/soak/bootstrap.sh)"
  out="$tmp/b" SOAK_COMMIT=c SOAK_HOURS=24 SOAK_MARKET=spot SOAK_ATTEMPT=1 started=t0
  mkdir -p "$out" && echo "$prog" >"$out/progress.json"
  stub interrupted notice
  jq -e '.status == "interrupted" and .tallies.runs.ok == 5 and .host.market == "spot" and .attempt == 1 and (.checks | not)' "$out/report.json" >/dev/null || exit 1
  rm "$out/progress.json" && stub error setup
  jq -e '.status == "error" and (.tallies | not) and .started == "t0"' "$out/report.json" >/dev/null
) && ok "the interrupted report keeps the counts so far; without progress it is a bare stub" || ko "bootstrap stub: $(cat "$tmp/b/report.json")"

echo "soak tooling tests: $pass passed, $fail failed"
(( fail == 0 ))
