#!/bin/sh
# temporal-schema (compose, admin-tools image): creates Temporal's two databases and moves their
# schema to this image's version, before the server starts (schema first, then server). Every
# step is idempotent, so it runs on every `docker compose up`, and an image bump upgrades the
# schema. It connects as surya_temporal (never the superuser), over TLS with the server
# certificate verified; there is no way to turn TLS off. docs/design/temporal-server-images.md
set -eu
: "${POSTGRES_SEEDS:?}" "${POSTGRES_USER:?}" "${SQL_PASSWORD:?}" "${SQL_TLS_CA_FILE:?}" "${SQL_TLS_SERVER_NAME:?}"
if [ ! -r "$SQL_TLS_CA_FILE" ]; then
  echo "temporal-schema: CA file $SQL_TLS_CA_FILE not readable; refusing to connect without TLS" >&2
  exit 1
fi
schema="${TEMPORAL_SCHEMA_DIR:-/etc/temporal/schema/postgresql/v12}"
tool() {
  temporal-sql-tool --plugin postgres12 --ep "$POSTGRES_SEEDS" -p "${DB_PORT:-5432}" -u "$POSTGRES_USER" \
    --tls --tls-ca-file "$SQL_TLS_CA_FILE" --tls-server-name "$SQL_TLS_SERVER_NAME" "$@"
}
for pair in temporal:temporal temporal_visibility:visibility; do
  db="${pair%%:*}" dir="${pair#*:}"
  tool --db "$db" create
  tool --db "$db" setup-schema -v 0.0   # only adds the version tables; skipped once a schema exists
  tool --db "$db" update-schema -d "$schema/$dir/versioned"
done
echo "temporal-schema: temporal and temporal_visibility are at this image's schema version"
