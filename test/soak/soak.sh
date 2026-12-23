#!/bin/sh
# OSS-05 soak (docs/design/horizontal-scale.md, section 8): DEVELOPMENT MATERIAL ONLY.
# Brings up the quick start with three replicas of each gateway (compose.soak.yaml), runs
# TestSoak for the given time, writes the report and tears everything down. Needs Docker, Go
# and root (the quick start's generated secrets are root-owned).
#
#   test/soak/soak.sh 2h [report.json] [extra go test -args ...]
#
# Exit status: 0 pass, 1 fail. The report is written either way (OSS-06 reuses it).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
qs="$root/deploy/compose/.quickstart"
dur=${1:?usage: soak.sh <duration, e.g. 2h> [report.json] [go test -args]}
report=${2:-$root/build/soak/report.json}
[ $# -ge 2 ] && shift 2 || shift $#
SURYA_REGISTRY=${SURYA_REGISTRY:-localhost/surya}
SURYA_VERSION=${SURYA_VERSION:-dev}
export SURYA_REGISTRY SURYA_VERSION

compose() {
  docker compose -p surya-quickstart --project-directory "$qs" -f "$root/deploy/compose/compose.yaml" \
    -f "$root/deploy/compose/compose.quickstart.yaml" -f "$root/deploy/compose/compose.soak.yaml" "$@"
}
down() { "$root/deploy/quickstart/quickstart.sh" down >/dev/null 2>&1 || true; }
trap down EXIT

"$root/deploy/quickstart/quickstart.sh" up
eval "$(docker run --rm --user 0:0 --network none -v "$root:/src:ro" -v "$qs:/q" "$SURYA_REGISTRY/surya:$SURYA_VERSION" dev env --dir /q)"
SURYA_CA_BUNDLE="$qs/pki/ca.crt"
export SURYA_CA_BUNDLE SURYA_ADMIN_DSN

# A second tenant (users operator-2, ...), and a task-scoped credential on every demo-ops call:
# both environments name the demo token service in demo-mcp (compose.soak.yaml), so each call
# leases a token and revokes it, through whichever replica, against a server that checks it.
compose run --rm quickstart-seed dev seed --src /src --dir /q --tenants 2 --secret-backend demo-sts
allow=$(compose exec -T postgres psql -U surya_admin -d surya -tAc \
  "SELECT string_agg(format('{tenant: %s, environments: [\"*\"]}', id), ', ') FROM surya.tenants")
mkdir -p "$qs/soak" && echo soak-workload > "$qs/soak/subject-token" && chmod 0644 "$qs/soak/subject-token"
sed -i 's/{name: demo-ops, credential: none}/{name: demo-ops, credential: environment}/' "$qs/config/agentgw.yaml"
cat >> "$qs/config/agentgw.yaml" <<EOF
secret_backends:
  - name: demo-sts
    kind: token_exchange
    token_endpoint: https://mcp.demo-ops.internal/sts/token
    revoke_endpoint: https://mcp.demo-ops.internal/sts/revoke
    client_id: surya-agentgw
    subject_token_file: /etc/surya/soak/subject-token
    audiences: {"https://mcp.demo-ops.internal/mcp": demo-ops}
    allow: [$allow]
EOF
compose up -d --force-recreate dex demo-mcp nats surya-gw surya-agentgw
SOAK_COMMIT=${SOAK_COMMIT:-$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)}
export SOAK_COMMIT

# go test's own timeout is above the longest soak (24 h) plus settling and checks; the EC2
# instance's 26-hour shutdown is the backstop.
rc=0
(cd "$root" && go test -tags=soak -count=1 -v -run '^TestSoak$' -timeout 25h30m ./test/soak/ \
  -args -soak.duration="$dur" -soak.report="$report" -soak.dir="$qs" "$@") || rc=1
compose ps -a --format '{{.Name}} {{.Status}}' || true
compose logs --no-color --tail 40 surya-agentgw surya-gw > "$(dirname "$report")/gateway-logs.txt" 2>&1 || true
exit $rc
