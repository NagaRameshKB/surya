#!/usr/bin/env bash
# Proves the shipped PostgreSQL service is post-quantum: starts the compose file's own postgres
# image with the compose file's own command (TLS 1.3, ssl_groups) and environment, then runs
# `surya tls check --required` against it and checks data checksums are on.
# Needs Docker (CI and release, like sec-images).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/surya-pg-pq.XXXXXX")"
name="surya-pg-pq-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

svc="$(POSTGRES_PASSWORD=x TEMPORAL_DB_PASSWORD=x SURYA_ADMIN_DSN=x SURYA_DB_DSN=x SURYA_HALT_SEED=x SURYA_KEK=x SURYA_CACHE_KEY=x \
  docker compose -f "$root/deploy/compose/compose.yaml" config --format json | jq -c '.services.postgres')"
image="$(jq -r '.image' <<<"$svc")"
mapfile -t cmd < <(jq -r '.command[]' <<<"$svc")
initdb_args="$(jq -r '.environment.POSTGRES_INITDB_ARGS // ""' <<<"$svc")"
printf '%s\n' "${cmd[@]}" | grep -q '^ssl_groups=X25519MLKEM768' ||
  { echo "check-pg-pq: compose postgres command has no hybrid ssl_groups" >&2; exit 1; }

# The container runs as the calling user, which has no passwd entry there: client tools must be
# given -U, or libpq cannot pick a user name and pg_isready reports "no attempt".
# A certificate for 127.0.0.1 at the paths the compose command names. The container runs as the
# calling user, so the 0600 key is readable without chown.
umask 077
mkdir -p "$work/pki"
openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 1 \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" \
  -keyout "$work/pki/tls.key" -out "$work/pki/tls.crt" >/dev/null 2>&1
chmod 0755 "$work" "$work/pki"
chmod 0644 "$work/pki/tls.crt"

uid="$(id -u)" gid="$(id -g)"
docker run -d --name "$name" --user "$uid:$gid" \
  --tmpfs "/var/lib/postgresql:rw,uid=$uid,gid=$gid,mode=0700" \
  -v "$work/pki:/etc/surya/pki/postgres:ro" \
  -e POSTGRES_PASSWORD="$(openssl rand -hex 16)" -e POSTGRES_INITDB_ARGS="$initdb_args" \
  -p 127.0.0.1::5432 "$image" "${cmd[@]}" >/dev/null

for _ in $(seq 60); do
  docker exec "$name" pg_isready -q -U postgres -h 127.0.0.1 && break
  sleep 1
done
docker exec "$name" pg_isready -q -U postgres -h 127.0.0.1 || { docker logs "$name" >&2; exit 1; }
port="$(docker port "$name" 5432/tcp | head -1 | sed 's/.*://')"

echo "check-pg-pq: $image"
docker exec "$name" psql -X -U postgres -Atc 'SELECT version()'
[[ "$(docker exec "$name" psql -X -U postgres -Atc 'SHOW data_checksums')" == on ]] ||
  { echo "check-pg-pq: data checksums are off" >&2; exit 1; }
(cd "$root" && go run ./cmd/surya tls check --required --ca "$work/pki/tls.crt" "postgres://127.0.0.1:$port")
