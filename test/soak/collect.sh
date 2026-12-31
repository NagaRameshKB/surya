#!/bin/bash
# Collect job of .github/workflows/soak-collect.yml (hourly, read-only role). It
#  1. terminates any soak instance running past 27 hours (the 26-hour shutdown failed);
#  2. finds the oldest report from the last 30 days that has no soak-report-<run> artifact
#     yet, downloads it with its logs into $OUT and writes name/status/attempt/hours to
#     $GITHUB_OUTPUT. The workflow uploads the artifact, which marks the report collected;
#  3. otherwise prints the latest hourly progress of a soak still running (progress.json).
#   env: SOAK_BUCKET AWS_REGION GH_TOKEN GITHUB_REPOSITORY OUT
set -euo pipefail
: "${SOAK_BUCKET:?}" "${AWS_REGION:?}" "${GITHUB_REPOSITORY:?}" "${OUT:?}"
emit() { echo "$1=$2" >>"${GITHUB_OUTPUT:-/dev/stdout}"; }
# counts prints the counts and the reference replicas' latest working set of a report or of
# progress.json (an interrupted run keeps them), when it has any.
counts() {
  jq -e '.tallies' "$1" >/dev/null 2>&1 || return 0
  echo; echo "| so far | ok | failed |"; echo "|---|---|---|"
  jq -r '.tallies | to_entries[] | "| \(.key) | \(.value.ok) | \(.value.failed) |"' "$1"
  echo; jq -r '.memory // {} | to_entries[] | select(.key | endswith("-1")) | select(.value | length > 0)
    | "\(.key): \(.value[0].bytes / 1e6 | floor) MB at start, \(.value[-1].bytes / 1e6 | floor) MB at \(.value[-1].at)"' "$1"
  echo; jq -r '.events // [] | .[]' "$1"
}

cutoff=$(date -u -d '27 hours ago' +%FT%TZ)
stray=$(aws ec2 describe-instances --filters Name=tag:surya-soak,Values=true Name=instance-state-name,Values=pending,running \
  --query "Reservations[].Instances[?LaunchTime<'$cutoff'].InstanceId" --output text)
if [ -n "$stray" ]; then
  echo "terminating soak instances older than 27 h: $stray"
  # shellcheck disable=SC2086 # a list of instance ids
  aws ec2 terminate-instances --instance-ids $stray >/dev/null
fi

since=$(date -u -d '30 days ago' +%FT%TZ)
keys=$(aws s3api list-objects-v2 --bucket "$SOAK_BUCKET" --prefix soak-reports/ \
  --query "sort_by(Contents[?ends_with(Key, '/report.json') && LastModified>='$since'], &LastModified)[].Key" --output text)
for key in $keys; do
  [ "$key" = None ] && continue
  name=${key#soak-reports/}
  name=${name%/report.json}
  [[ $name =~ ^[0-9]+-a[1-9]$ ]] || { echo "skipping unexpected key $key"; continue; }
  have=$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts?name=soak-report-$name" --jq .total_count)
  [ "$have" = 0 ] || continue
  mkdir -p "$OUT"
  for f in report.json log.txt gateway-logs.txt; do
    aws s3 cp --only-show-errors "s3://$SOAK_BUCKET/soak-reports/$name/$f" "$OUT/$f" || true
  done
  # The instance wrote the report, so its fields are checked before they become outputs: a line
  # break in one would add outputs of its own. A report that fails the check is never retried.
  field() { jq -r "$1" "$OUT/report.json" 2>/dev/null || true; }
  status=$(field .status) commit=$(field .commit) hours=$(field '.duration | sub("h.*"; "")')
  if ! [[ $status =~ ^(pass|fail|interrupted|error)$ && $commit =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ && $hours =~ ^[0-9]{1,2}$ ]]; then
    status=invalid commit="" hours=""
  fi
  emit name "$name"
  emit status "$status"
  emit attempt "${name##*-a}"
  emit commit "$commit"
  emit hours "$hours"
  {
    echo "### Soak $name: $status"
    echo "Commit \`$commit\`, $(jq -r .duration "$OUT/report.json"), $(jq -r '.host.instance_type + " " + .host.market' "$OUT/report.json")."
    if jq -e '.checks' "$OUT/report.json" >/dev/null; then
      echo; echo "| check | result | detail |"; echo "|---|---|---|"
      jq -r '.checks[] | "| \(.name) | \(if .ok then "pass" else "**FAIL**" end) | \(.detail | gsub("\\|"; "/")) |"' "$OUT/report.json"
    else
      echo; jq -r '.detail // ""' "$OUT/report.json"
      counts "$OUT/report.json"
    fi
  } >>"${GITHUB_STEP_SUMMARY:-/dev/stdout}"
  exit 0
done
echo "no new soak report"
emit name ""
running=$(aws s3api list-objects-v2 --bucket "$SOAK_BUCKET" --prefix soak-reports/ \
  --query "sort_by(Contents[?ends_with(Key, '/progress.json') && LastModified>='$cutoff'], &LastModified)[-1].Key" --output text)
name=${running#soak-reports/}
name=${name%/progress.json}
if [[ $name =~ ^[0-9]+-a[1-9]$ ]] && ! aws s3api head-object --bucket "$SOAK_BUCKET" --key "soak-reports/$name/report.json" >/dev/null 2>&1; then
  mkdir -p "$OUT/running"
  aws s3 cp --only-show-errors "s3://$SOAK_BUCKET/$running" "$OUT/running/progress.json"
  # Also in the job log, which the API serves (a step summary is only on the run page).
  { echo "### Soak $name: running (hourly progress)"; counts "$OUT/running/progress.json"; } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
fi
