#!/usr/bin/env bash
# Offline tests for compose Temporal (docs/design/temporal-server-images.md): the server runs
# from temporalio/server with mutual TLS and a verified TLS database link, the schema and
# namespace jobs keep to Temporal's own role, and the two setup scripts behave as designed
# (stub temporal-sql-tool and temporal binaries; the real stack runs in make test-quickstart).
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
dir=deploy/compose/temporal

echo "== compose Temporal services"
grep -rq 'temporalio/auto-setup' deploy/ && ko "deprecated temporalio/auto-setup still used in deploy/" || ok "no temporalio/auto-setup image in deploy/"
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  POSTGRES_PASSWORD=x TEMPORAL_DB_PASSWORD=x SURYA_ADMIN_DSN=x SURYA_DB_DSN=x SURYA_HALT_SEED=x SURYA_KEK=x SURYA_CACHE_KEY=x \
    docker compose -f deploy/compose/compose.yaml config --format json > "$tmp/c.json" 2>/dev/null
  svc() { jq -c ".services[\"$1\"]" "$tmp/c.json"; }
  t="$(svc temporal)" s="$(svc temporal-schema)" n="$(svc temporal-namespace)"
  [[ "$(jq -r .image <<<"$t")" == temporalio/server:*@sha256:* ]] && ok "server is temporalio/server, pinned by digest" || ko "server image: $(jq -r .image <<<"$t")"
  v() { jq -r .image <<<"$1" | sed 's/^[^:]*:\([^@]*\)@.*/\1/'; }
  [[ "$(v "$t")" == "$(v "$s")" && "$(v "$s")" == "$(v "$n")" && "$(jq -r .image <<<"$s")" == temporalio/admin-tools:* ]] &&
    ok "server, schema and namespace jobs share one Temporal version ($(v "$t"))" || ko "Temporal versions differ: $(v "$t") $(v "$s") $(v "$n")"
  [[ "$(jq -r '.environment.TEMPORAL_TLS_REQUIRE_CLIENT_AUTH' <<<"$t")" == true && "$(jq -r '.environment.SQL_TLS_ENABLED' <<<"$t")" == true &&
     "$(jq -r '.environment.SQL_HOST_VERIFICATION' <<<"$t")" == true ]] &&
    ok "compose Temporal requires mutual TLS and a verified TLS database link" || ko "compose Temporal without mutual TLS or database TLS"
  [[ "$(jq -r '.environment.POSTGRES_USER' <<<"$t")" == surya_temporal && "$(jq -r '.environment.POSTGRES_USER' <<<"$s")" == surya_temporal ]] &&
    ok "compose Temporal and its schema job use their own database role" || ko "compose Temporal uses the superuser"
  [[ "$(jq -r '.environment.SQL_TLS_CA_FILE' <<<"$s")" == /etc/surya/pki/ca.crt ]] && ok "schema job verifies the database certificate" || ko "schema job without a CA"
  [[ "$(jq -r '.read_only' <<<"$s")" == true && "$(jq -r '.read_only' <<<"$n")" == true && "$(jq -c '.networks | keys' <<<"$s")" == '["data"]' ]] &&
    ok "setup jobs are read-only and on the data network only" || ko "setup jobs writable or on extra networks"
  [[ "$(jq -r '.depends_on.temporal.condition' <<<"$n")" == service_started &&
     "$(jq -r '.depends_on["temporal-schema"].condition' <<<"$t")" == service_completed_successfully &&
     "$(jq -r '.depends_on["temporal-namespace"].condition' <<<"$(svc surya-agentgw)")" == service_completed_successfully ]] &&
    ok "schema before server, namespace before surya-agentgw" || ko "Temporal start order broken"
  [[ "$(jq -r '.environment.TEMPORAL_RETENTION' <<<"$n")" == 7d ]] && ok "namespace retention defaults to 7d" || ko "retention default: $(jq -r '.environment.TEMPORAL_RETENTION' <<<"$n")"
  r=$(POSTGRES_PASSWORD=x TEMPORAL_DB_PASSWORD=x SURYA_ADMIN_DSN=x SURYA_DB_DSN=x SURYA_HALT_SEED=x SURYA_KEK=x SURYA_CACHE_KEY=x TEMPORAL_RETENTION=30d \
    docker compose -f deploy/compose/compose.yaml config --format json 2>/dev/null | jq -r '.services["temporal-namespace"].environment.TEMPORAL_RETENTION')
  [[ "$r" == 30d ]] && ok "TEMPORAL_RETENTION sets the retention" || ko "TEMPORAL_RETENTION ignored: $r"
else
  echo "skip: docker compose not available"
fi

echo "== setup-schema.sh (stub temporal-sql-tool)"
mkdir -p "$tmp/bin"
printf '#!/bin/sh\necho "$*" >> "$LOG"\n' > "$tmp/bin/temporal-sql-tool"
chmod +x "$tmp/bin/temporal-sql-tool"
touch "$tmp/ca.crt"
export LOG="$tmp/log"
schema() { env PATH="$tmp/bin:$PATH" POSTGRES_SEEDS=postgres POSTGRES_USER=surya_temporal SQL_PASSWORD=x \
  SQL_TLS_SERVER_NAME=postgres "$@" sh "$dir/setup-schema.sh"; }
: > "$LOG"
schema SQL_TLS_CA_FILE="$tmp/missing.crt" >/dev/null 2>&1 && ko "schema job must refuse without a CA file" || ok "schema job refuses without a CA file"
[[ ! -s "$LOG" ]] && ok "nothing connects without the CA file" || ko "connected without the CA file"
schema SQL_TLS_CA_FILE="$tmp/ca.crt" >/dev/null 2>&1 && ok "schema job runs" || ko "schema job failed"
[[ $(wc -l <"$LOG") -eq 6 && $(grep -c -- "--tls --tls-ca-file $tmp/ca.crt --tls-server-name postgres" "$LOG") -eq 6 ]] &&
  ok "every schema step uses verified TLS" || ko "a schema step without TLS: $(cat "$LOG")"
grep -q -- '--db temporal update-schema -d /etc/temporal/schema/postgresql/v12/temporal/versioned' "$LOG" &&
  grep -q -- '--db temporal_visibility update-schema -d /etc/temporal/schema/postgresql/v12/visibility/versioned' "$LOG" &&
  ok "both databases are updated to the image's schema" || ko "schema update missing: $(cat "$LOG")"

echo "== create-namespace.sh (stub temporal)"
cat > "$tmp/bin/temporal" <<'T'
#!/bin/sh
echo "$*" >> "$LOG"
case "$*" in *"namespace describe"*) [ -n "${NS_EXISTS:-}" ] ;; *) true ;; esac
T
chmod +x "$tmp/bin/temporal"
ns() { env PATH="$tmp/bin:$PATH" TEMPORAL_ADDRESS=temporal:7233 TEMPORAL_NAMESPACE=surya "$@" sh "$dir/create-namespace.sh"; }
: > "$LOG"; ns TEMPORAL_RETENTION=7d >/dev/null 2>&1 && grep -q 'namespace create -n surya --retention 7d' "$LOG" &&
  ok "a missing namespace is created with the retention" || ko "namespace not created: $(cat "$LOG")"
: > "$LOG"; ns TEMPORAL_RETENTION=72h NS_EXISTS=1 >/dev/null 2>&1 && grep -q 'namespace update -n surya --retention 72h' "$LOG" &&
  ! grep -q 'namespace create' "$LOG" && ok "an existing namespace gets the new retention" || ko "existing namespace not updated: $(cat "$LOG")"
: > "$LOG"; ns TEMPORAL_RETENTION=forever >/dev/null 2>&1 && ko "a bad retention must fail" || { [[ ! -s "$LOG" ]] && ok "a bad retention fails before any call" || ko "bad retention reached the server"; }

echo "temporal compose tests: $pass passed, $fail failed"
(( fail == 0 ))
