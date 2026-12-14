#!/usr/bin/env bash
# First start of the PostgreSQL volume only (docker-entrypoint-initdb.d): Temporal gets its own
# login role. It may create its own databases (temporal, temporal_visibility) and nothing else:
# not a superuser, no BYPASSRLS, no grants on SURYA's schema (GHSA-vrc3). Existing volumes:
# docs/runbooks/install.md, "Temporal database role".
set -euo pipefail
: "${TEMPORAL_DB_PASSWORD:?export TEMPORAL_DB_PASSWORD}"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v pw="$TEMPORAL_DB_PASSWORD" <<'SQL'
CREATE ROLE surya_temporal LOGIN CREATEDB NOSUPERUSER NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'pw';
SQL
