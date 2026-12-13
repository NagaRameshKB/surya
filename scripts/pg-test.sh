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
# TLS 1.3 only, as deployed (issue 8); tests that do not ask for TLS still use sslmode=disable.
"${as[@]}" openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" \
  -keyout "$dir/data/server.key" -out "$dir/data/server.crt" >/dev/null 2>&1
# Hybrid post-quantum key exchange first, as deployed, where the server can do it: PostgreSQL 18+
# (ssl_groups) linked against an OpenSSL with ML-KEM (3.5+). Older servers stay classical.
groups=""
export SURYA_TEST_PG_EXPECT_HYBRID=0
major="$(basename "$(dirname "$pgbin")")"
if [[ "${major%%.*}" -ge 18 ]] && openssl list -kem-algorithms 2>/dev/null | grep -qi mlkem768; then
  groups="-c ssl_groups=X25519MLKEM768:X25519:prime256v1"
  export SURYA_TEST_PG_EXPECT_HYBRID=1
fi
"${as[@]}" "$pgbin/pg_ctl" -D "$dir/data" -w -l "$dir/log" \
  -o "-p $port -k $dir -c listen_addresses=127.0.0.1 -c fsync=off -c max_connections=200 -c ssl=on -c ssl_min_protocol_version=TLSv1.3 $groups" start >/dev/null
export SURYA_TEST_PG_DSN="host=127.0.0.1 port=$port user=postgres dbname=postgres sslmode=disable"
export SURYA_TEST_PG_TLS_CA="$dir/data/server.crt"
cd "$root"
"$@"
