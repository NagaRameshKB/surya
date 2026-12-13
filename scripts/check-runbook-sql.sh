#!/usr/bin/env bash
# Proves the SQL in docs/runbooks/trace-retention.md: run under scripts/pg-test.sh.
#   scripts/pg-test.sh scripts/check-runbook-sql.sh
# Seeds runs/traces aged 40 d, 1 d and a live run with a 45 d trace, runs the runbook's purge
# block verbatim as the admin, and checks that surya_app cannot delete traces itself.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
bin="$(mktemp -d)"; trap 'rm -rf "$bin"' EXIT
(cd "$root" && go build -o "$bin/surya" ./cmd/surya)
export SURYA_ADMIN_DSN="$SURYA_TEST_PG_DSN"
"$bin/surya" db migrate | tail -1
"$bin/surya" db create-tenant --name acme --env dev=dev | tail -1
P="psql -X -q -v ON_ERROR_STOP=1 -At"
dsn="$SURYA_TEST_PG_DSN"
$P "$dsn" <<'SQL'
INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent, requested_by, state, finished_at, started_at)
 SELECT e.tenant_id, e.id, r.id, 'a', 'u', 'TASK_STATE_COMPLETED', r.f, coalesce(r.f, now()) FROM surya.environments e,
 (VALUES ('old', now() - interval '40 days'), ('new', now() - interval '1 day'), ('live', NULL)) AS r(id, f);
INSERT INTO surya.trace_events (tenant_id, environment_id, trace_id, span_id, run_id, agent, kind, occurred_at)
 SELECT e.tenant_id, e.id, repeat('a',32), repeat('b',16), r.id, 'a', 'plan', r.t FROM surya.environments e,
 (VALUES ('old', now() - interval '40 days'), ('new', now() - interval '1 day'), ('live', now() - interval '45 days')) AS r(id, t);
SQL
out="$($P "host=127.0.0.1 port=${SURYA_TEST_PG_PORT:-55432} user=surya_app dbname=postgres sslmode=disable" -c "DELETE FROM surya.trace_events" 2>&1 || true)"
echo "app role delete: $out"; [[ "$out" == *"permission denied"* ]] || { echo "FAIL app role can delete"; exit 1; }
sed -n '/^```sql/,/^```/p' "$root"/docs/runbooks/trace-retention.md | sed '1d;$d' > "$bin"/purge.sql
$P "$dsn" -f "$bin"/purge.sql
echo "remaining runs: $($P "$dsn" -c "SELECT string_agg(id, ',' ORDER BY id) FROM surya.agent_runs")"
echo "remaining traces: $($P "$dsn" -c "SELECT string_agg(run_id, ',' ORDER BY run_id) FROM surya.trace_events")"
runs="$($P "$dsn" -c "SELECT string_agg(id, ',' ORDER BY id) FROM surya.agent_runs")"
traces="$($P "$dsn" -c "SELECT string_agg(run_id, ',' ORDER BY run_id) FROM surya.trace_events")"
[[ "$runs" == "live,new" && "$traces" == "new" ]] || { echo "FAIL purge"; exit 1; }
echo "PASS trace-retention purge"
