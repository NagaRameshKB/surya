#!/bin/bash
# Runs on the throw-away EC2 spot instance (docs/design/horizontal-scale.md, section 8). The
# launch job's user data clones the repository at the approved commit, schedules the 26-hour
# backstop shutdown and execs this script as root with:
#   SOAK_COMMIT SOAK_HOURS SOAK_BUCKET SOAK_PREFIX SOAK_REGION SOAK_MARKET SOAK_ATTEMPT
# It installs Docker and Go, runs test/soak/soak.sh, uploads the report and logs to
# s3://$SOAK_BUCKET/$SOAK_PREFIX/ and powers off; shutdown terminates the instance
# (launch template). A spot interruption notice uploads an "interrupted" report first.
# The instance role may only PutObject under soak-reports/; nothing else is reachable.
set -uo pipefail
: "${SOAK_COMMIT:?}" "${SOAK_HOURS:?}" "${SOAK_BUCKET:?}" "${SOAK_PREFIX:?}" "${SOAK_REGION:?}"
export SOAK_MARKET=${SOAK_MARKET:-spot} SOAK_ATTEMPT=${SOAK_ATTEMPT:-1}
root=$(cd "$(dirname "$0")/../.." && pwd)
out=/var/lib/surya-soak
log=$out/log.txt
mkdir -p "$out"
exec > >(tee -a "$log") 2>&1
started=$(date -u +%FT%TZ)

imds() { # IMDSv2 only (the launch template requires tokens)
  local tok
  tok=$(curl -sf -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 300' http://169.254.169.254/latest/api/token) || return 1
  curl -sf -H "X-aws-ec2-metadata-token: $tok" "http://169.254.169.254/latest/$1"
}

# put uploads a file with the instance role's temporary credentials (curl SigV4, no AWS CLI).
put() {
  local role creds
  role=$(imds meta-data/iam/security-credentials/) || return 1
  creds=$(imds "meta-data/iam/security-credentials/$role") || return 1
  curl -sf --retry 5 --aws-sigv4 "aws:amz:$SOAK_REGION:s3" \
    --user "$(jq -r .AccessKeyId <<<"$creds"):$(jq -r .SecretAccessKey <<<"$creds")" \
    -H "x-amz-security-token: $(jq -r .Token <<<"$creds")" \
    --upload-file "$1" "https://$SOAK_BUCKET.s3.$SOAK_REGION.amazonaws.com/$SOAK_PREFIX/$2"
}

# stub writes a report for a run that produced none: interrupted (spot) or error (setup). It
# keeps the soak's last progress.json (counts, events, memory so far) when there is one.
stub() {
  local base='{}'
  [ -s "$out/progress.json" ] && base=$(cat "$out/progress.json")
  jq --arg s "$1" --arg d "$2" --arg c "$SOAK_COMMIT" --arg st "$started" --arg h "$SOAK_HOURS" \
    --arg it "${SOAK_INSTANCE_TYPE:-}" --arg m "$SOAK_MARKET" --arg a "$SOAK_ATTEMPT" \
    '. + {status:$s, detail:$d, commit:$c, started:(.started // $st), ended:(now|todate), duration:($h+"h"),
      host:((.host // {}) + {instance_type:$it, market:$m}), attempt:($a|tonumber)} | del(.checks)' \
    <<<"$base" > "$out/report.json"
}

# Every hour the soak's progress.json and the log so far go to S3 (progress.json, log.txt), so
# a run cut short still shows how it went; soak-collect prints the latest of a running soak.
upload_progress() {
  while sleep 3600; do
    [ -s "$out/progress.json" ] && put "$out/progress.json" progress.json && put "$log" log.txt
  done
}

finish() {
  [ -s "$out/report.json" ] || stub error "the soak produced no report; see log.txt"
  put "$out/report.json" report.json
  put "$log" log.txt
  [ -f "$out/gateway-logs.txt" ] && put "$out/gateway-logs.txt" gateway-logs.txt
  shutdown -h now
}

# A spot interruption gives two minutes' notice: report it, then let the instance go.
watch_interruption() {
  while sleep 5; do
    if imds meta-data/spot/instance-action >/dev/null 2>&1; then
      echo "spot interruption notice at $(date -u +%FT%TZ)"
      stub interrupted "spot interruption notice; the run counts as not run (counts so far kept)"
      put "$out/report.json" report.json
      put "$log" log.txt
      shutdown -h now
      return
    fi
  done
}

echo "soak $SOAK_HOURS h of $SOAK_COMMIT (attempt $SOAK_ATTEMPT, $SOAK_MARKET) starting $started"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q && apt-get install -yq ca-certificates curl jq git golang-go || { finish; exit 1; }
SOAK_INSTANCE_TYPE=$(imds meta-data/instance-type || echo unknown)
export SOAK_INSTANCE_TYPE
[ "$SOAK_MARKET" = spot ] && watch_interruption &
upload_progress &

# Docker Engine and the compose plugin from Docker's repository (compose.yaml needs !override).
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update -q && apt-get install -yq docker-ce docker-ce-cli containerd.io docker-compose-plugin || { finish; exit 1; }

# Go: the distribution's go fetches the toolchain go.mod names, checked against sum.golang.org.
export GOTOOLCHAIN
GOTOOLCHAIN=$(awk '/^toolchain /{print $2}' "$root/go.mod")
export HOME=/root GOPATH=/root/go GOCACHE=/root/.cache/go-build
go version || { finish; exit 1; }

"$root/test/soak/soak.sh" "${SOAK_HOURS}h" "$out/report.json" || true
finish
