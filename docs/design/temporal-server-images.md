# Design: Temporal on `temporalio/server` + `admin-tools`, off the deprecated `auto-setup`

Status: **approved** by Ram on 2026-12-22, with retention as a setting (default 7 days) and no web UI. Found by the daily scan (#36) on
2026-12-22, the first run that scanned third-party images (PR #93).

## Problem

Compose runs Temporal from `temporalio/auto-setup:1.29.3`. That image is deprecated: its Docker
Hub page says "This image is no longer maintained and will not receive updates" and points to
`temporalio/server` and `temporalio/admin-tools`. Its last tag is 1.29.7, while the server is at
1.33.0. It is also the image Temporal itself says not to run in production.

It is now by far the worst finding of the daily scan (trivy, fixable HIGH/CRITICAL, 2026-12-22):

| Image | Unique CVEs | Rows HIGH / CRITICAL | Main sources |
|---|---|---|---|
| `temporalio/auto-setup:1.29.3` (pinned) | 96 | 423 / 27 | OpenSSL 3.5.0, busybox, old grpc, grpc-gateway, echo, thrift, Go stdlib 1.24/1.25 in bundled tools |
| `temporalio/auto-setup:1.29.7` (last tag) | 63 | 248 / 9 | the same bundled tools, not rebuilt |
| `temporalio/server:1.33.0` | 0 | 0 / 0 | |
| `temporalio/admin-tools:1.33.0` | 0 | 0 / 0 | |

A Dependabot digest bump cannot fix this: there is no newer `auto-setup` to bump to.

Only Compose is affected. The Helm chart does not run Temporal; it points `surya-agentgw` at
an operator's own Temporal (`temporal.host_port`), and `docs/runbooks/install.md` already asks
for mutual TLS and a non-superuser role there.

## What `auto-setup` does for us today

`deploy/compose/compose.yaml` relies on its entrypoint script for three things beyond the server:

1. **Databases and schema.** It runs `temporal-sql-tool` to create `temporal` and
   `temporal_visibility` (as `surya_temporal`, which has `CREATEDB` and nothing more, from
   `initdb/10-temporal-role.sh`), `setup-schema -v 0.0`, then `update-schema` to the image's
   version, over TLS with the server certificate verified (`POSTGRES_TLS_*`).
2. **The `surya` namespace** (`DEFAULT_NAMESPACE`), created with the `temporal` CLI over mutual
   TLS (`TEMPORAL_ADDRESS`, `TEMPORAL_TLS_*`), retention 24 h by default.
3. **The server**, configured from environment variables through the image's config template:
   database link (`SQL_TLS_ENABLED`, `SQL_CA`, `SQL_HOST_VERIFICATION`, `SQL_HOST_NAME`) and
   frontend/internode mutual TLS (`TEMPORAL_TLS_*`).

`temporalio/server:1.33.0` reads the same variables for (3): its `docker/config_template.yaml`
still has `SQL_TLS_ENABLED`, `SQL_CA`, `SQL_HOST_VERIFICATION`, `SQL_HOST_NAME`, all
`TEMPORAL_TLS_*` used today, `POSTGRES_SEEDS/USER/PWD`, `DB`, `DB_PORT` and
`NUM_HISTORY_SHARDS`. So (3) moves unchanged; (1) and (2) need a replacement.

## Decision

Three Compose services replace the one `temporal` service, all pinned by digest at the same
Temporal version (Dependabot already watches `deploy/compose`, so it bumps all three):

| Service | Image | Runs | Lifetime |
|---|---|---|---|
| `temporal-schema` | `temporalio/admin-tools:1.33.0` | `deploy/compose/temporal/setup-schema.sh` | one-shot; must exit 0 |
| `temporal` | `temporalio/server:1.33.0` | the server, same environment as today minus the setup variables | long-running; `depends_on: temporal-schema: service_completed_successfully` |
| `temporal-namespace` | `temporalio/admin-tools:1.33.0` | `deploy/compose/temporal/create-namespace.sh` | one-shot; `depends_on: temporal: service_started`, then waits for `cluster health` |

The gateways' `depends_on` moves from `temporal` to `temporal-namespace` (completed), so
`surya-agentgw` never starts against a server without its namespace.

1. **`setup-schema.sh`** (first-party, about 30 lines, shellcheck clean), for each of
   `temporal` and `temporal_visibility`, as `surya_temporal`, always with `--tls
   --tls-ca-file /etc/surya/pki/ca.crt --tls-server-name postgres` and host verification on:
   - `create`, `setup-schema -v 0.0` and `update-schema -d
     /etc/temporal/schema/postgresql/v12/<db>/versioned`, every time. All three are idempotent
     (checked against 1.33.0: on a second run `create` succeeds, `setup-schema` skips because
     the schema is newer than 0.0, and `update-schema` finds zero updates), so the script needs
     no branches, and a later image bump moves the schema forward before the server starts
     (Temporal's rule: schema first, then server).
   It refuses to run without TLS: there is no flag to turn it off.
2. **`create-namespace.sh`** waits for `temporal operator cluster health`, then creates `surya`
   if `namespace describe` does not find it, or sets its retention if it does. Retention (how
   long Temporal keeps a finished workflow's history) is the setting `TEMPORAL_RETENTION`,
   default `7d` (was a fixed 24 h); a value that is not a duration fails the job. It connects
   with the `temporal` client certificate from `./pki`, as the `auto-setup` CLI step did.
   The server also needs a dynamic config file, which `auto-setup` shipped:
   `deploy/compose/temporal/dynamicconfig.yaml`, empty, so Temporal's defaults apply.
3. **Least privilege stays as it is.** No service uses the PostgreSQL superuser;
   `surya_temporal` keeps `CREATEDB` only. The setup containers get `read_only: true`,
   `no-new-privileges`, the `data` network only, and only the CA and the `temporal` certificate.
4. **History shards stay at 4** (the `auto-setup` default today), set explicitly with
   `NUM_HISTORY_SHARDS=4`. The value cannot change after the first start, and Compose is the
   single-node install. Large installs use their own Temporal via Helm.
5. **Version: 1.33.0 for new installs.** Temporal only guarantees data compatibility between
   consecutive minor versions, so an existing Compose install on 1.29 moves 1.30 → 1.31 → 1.32
   → 1.33, running `temporal-schema` and starting the server at each step. That is a runbook
   section in `docs/runbooks/upgrade.md` with the four pinned digests, not new tooling: as with
   the PostgreSQL 18 move, no known install has Temporal data yet, and tooling is built when one
   needs it.

## Rejected alternatives

- **Stay on `auto-setup` 1.29.7.** Still 63 CVEs (9 critical rows), and never updated again.
- **Let `surya` (the operator CLI) run the schema and namespace setup.** It would need the
  Temporal schema files and `temporal-sql-tool`'s logic inside our binary, and our CLI would
  then own Temporal's upgrade path. `admin-tools` is Temporal's supported tool for exactly this.
- **Build our own image** from `temporalio/server` plus the setup script. One more first-party
  image to build, sign and patch, for a script that `admin-tools` can run as is.

## Tests (regression gates)

| Test | Suite | Proves |
|---|---|---|
| Compose checks in `scripts/test-tooling.sh` (rendered with `docker compose config`) | tooling | `temporal` uses `temporalio/server`; no `auto-setup` image anywhere in `deploy/`; schema and namespace jobs use `surya_temporal`, never the superuser; `SQL_TLS_ENABLED`, host verification and `TEMPORAL_TLS_REQUIRE_CLIENT_AUTH` stay on; the gateways depend on `temporal-namespace` |
| `scripts/test-temporal-compose.sh`: `setup-schema.sh` refuses without the CA file and runs every step over verified TLS; `create-namespace.sh` creates, updates retention, refuses a bad value | tooling (stub binaries) | the scripts' behaviour |
| `make test-quickstart` | quickstart (CI) | the real stack starts from empty volumes in under 10 minutes and the walkthrough completes on Temporal 1.33 |
| restart of the stack with existing volumes | quickstart (CI) | the second `setup-schema` run is a no-op and the namespace is found, not recreated |
| `TestTemporalOutageRefusesNewWork` | chaos | unchanged; still passes |
| daily `make sec-images-third-party` | security scan | the scan lists `temporalio/server` and `admin-tools` (derived from compose) and finds no fixable HIGH/CRITICAL in them |

## Docs to change with the code

`docs/runbooks/install.md` (services, the role section), `upgrade.md` (the 1.29 → 1.33 steps),
`backup-restore.md` (unchanged databases, new service names), `patching.md` and
`docs/design/fast-patching.md` (the Temporal row), `deploy/README.md`, `docs/STATUS.md`.

## Open questions

1. ~~Retention for the `surya` namespace?~~ Decided 2026-12-22: a setting,
   `TEMPORAL_RETENTION`, default 7 days.
2. ~~Should Compose also add the Temporal Web UI?~~ Decided 2026-12-22: no. It is another
   surface to secure, and the SURYA console already shows runs.

## Sources

- [temporalio/auto-setup on Docker Hub](https://hub.docker.com/r/temporalio/auto-setup) (deprecation notice)
- [Run a small self-hosted Temporal Service](https://docs.temporal.io/self-hosted-guide/small-deployment) (server + admin-tools, schema with `temporal-sql-tool`, upgrade one minor version at a time)
- `temporalio/samples-server` `compose/docker-compose-postgres.yml` and `compose/scripts/setup-postgres.sh` (reference layout)
- `temporalio/temporal` v1.33.0 `docker/config_template.yaml` (environment variables the server reads)
- `temporalio/docker-builds` `docker/auto-setup.sh` (what `auto-setup` runs today)
