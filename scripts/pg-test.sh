#!/usr/bin/env bash
# Runs a command against a throw-away local PostgreSQL (no Docker needed; works air-gapped).
#   scripts/pg-test.sh <command...>
# If SURYA_TEST_PG_DSN is already set, the command runs against that server unchanged.
# Lease roles (surya_lease_*) must authenticate with SCRAM so password expiry is really tested;
# the bootstrap superuser and the runtime roles use trust on 127.0.0.1 only.
set -euo pipefail
if [[ -n "${SURYA_TEST_PG_DSN:-}" ]]; then exec "$@"; fi

root="$(cd "$(dirname "$0")/.." && pwd)"
pgbin="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1)"
[[ -x "$pgbin/initdb" ]] || { echo "pg-test: PostgreSQL server binaries not found" >&2; exit 1; }
port="${SURYA_TEST_PG_PORT:-55432}"
dir="$(mktemp -d "${TMPDIR:-/tmp}/surya-pg.XXXXXX")"
as=()
if [[ "$(id -u)" == "0" ]]; then
  chown postgres "$dir"
  as=(runuser -u postgres --)
fi

cleanup() {
  "${as[@]}" "$pgbin/pg_ctl" -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT

"${as[@]}" "$pgbin/initdb" -D "$dir/data" -U postgres -A trust --no-sync >/dev/null
cat > "$dir/hba" <<'EOF'
local all all                         trust
host  all /^surya_lease_ 127.0.0.1/32 scram-sha-256
host  all all            127.0.0.1/32 trust
EOF
"${as[@]}" cp "$dir/hba" "$dir/data/pg_hba.conf"
"${as[@]}" "$pgbin/pg_ctl" -D "$dir/data" -w -l "$dir/log" \
  -o "-p $port -k $dir -c listen_addresses=127.0.0.1 -c fsync=off -c max_connections=200" start >/dev/null
export SURYA_TEST_PG_DSN="host=127.0.0.1 port=$port user=postgres dbname=postgres sslmode=disable"
cd "$root"
"$@"
