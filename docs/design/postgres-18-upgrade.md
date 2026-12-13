# Design: PostgreSQL 16 → 18 with pg_upgrade, for post-quantum database TLS

Follows issue 8 (TLS 1.3 everywhere, hybrid ML-KEM) and Dependabot PR #17 (pgvector 1.0.0).
Status: approved (PR #22). Since no site has data yet, new installs start directly on
PostgreSQL 18 (compose image, `ssl_groups`, checksums on, `database_post_quantum_tls: required`,
CI on 18 plus `make check-pg-pq`). The `pg_upgrade` tooling below is kept on file and is built
only when a real install with PostgreSQL 16 data needs to move.

## Problem

Every SURYA link negotiates hybrid post-quantum key exchange (X25519MLKEM768) except the
database. After #17 the compose image is `pgvector/pgvector:1.0.0-pg16` on Debian 13 with
OpenSSL 3.5.10, and it is still classical:

| Server | Setting | `surya tls check` |
|---|---|---|
| PostgreSQL 16.x, OpenSSL 3.5.10 | default (`ssl_ecdh_curve = prime256v1`) | TLS 1.3, CurveP256, post-quantum: no; `--required` fails |
| PostgreSQL 16.x, OpenSSL 3.5.10 | `ssl_ecdh_curve = 'X25519MLKEM768'` | server refuses to start: `ECDH: unrecognized curve name` |
| PostgreSQL 18.7, OpenSSL 3.5.10 | default `ssl_groups` (`X25519:prime256v1`) | TLS 1.3, X25519, post-quantum: no |
| PostgreSQL 18.7, OpenSSL 3.5.10 | `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` | TLS 1.3, **X25519MLKEM768, post-quantum: yes**; `--required` passes |

PostgreSQL 16 and 17 hand OpenSSL exactly one elliptic curve, so no OpenSSL upgrade helps.
PostgreSQL 18 replaced that with `ssl_groups`, a list that accepts hybrid groups. The database is
also where the most sensitive data at rest moves over the wire (audit ledger, traces, cache), so
it is the link where "harvest now, decrypt later" matters most.

## Decision

1. **Target** `pgvector/pgvector:1.0.0-pg18` (PostgreSQL 18.7, pgvector 1.0.0, Debian 13),
   pinned by digest like every image; Dependabot keeps it current. PostgreSQL 17 is skipped: it
   has the same single-curve limit as 16.
2. **Server TLS** adds `ssl_groups=X25519MLKEM768:X25519:prime256v1` next to the existing
   `ssl=on` and `ssl_min_protocol_version=TLSv1.3`. Hybrid first, classical groups kept so a
   client that cannot do ML-KEM still connects under `preferred`.
3. **Method: `pg_upgrade` in copy mode** (not `--link`), so the PostgreSQL 16 volume is left
   untouched and rollback is "start the old image on the old volume". It needs free disk equal to
   the database size. `pg_dump`/`pg_restore` stays the documented fallback.
4. **Upgrade tool: a first-party one-shot image `surya-pg-upgrade`**, built from the two pinned
   pgvector images: the PostgreSQL 18 image, plus `/usr/lib/postgresql/16` and
   `/usr/share/postgresql/16` copied from the 1.0.0-pg16 image. Both are Debian 13 with the same
   libraries, so no package download is needed, which keeps it air-gap friendly. It is built and
   scanned by `make sec-images` like the other first-party images and shipped in the air-gap
   bundle. No third-party upgrade image is added.
5. **Data checksums match the old cluster.** PostgreSQL 18's `initdb` enables checksums by
   default and `pg_upgrade` refuses a mismatch ("old cluster does not use data checksums but the
   new one does"). The tool runs `initdb --no-data-checksums` when the old cluster has none.
   Turning checksums on afterwards (`pg_checksums --enable`, offline) is an optional later step
   (open question 2).
6. **`post_quantum_tls` for the database** moves from `preferred` to `required` in the shipped
   compose config only after `surya tls check --required postgres://postgres:5432` passes in
   the upgraded stack. Helm sites run their own PostgreSQL; the runbook tells them the same two
   requirements (PostgreSQL 18+, `ssl_groups` with a hybrid group) and the same check.

## Rehearsal (done for this design, in a chroot of the real images)

1. A PostgreSQL 16 cluster from `1.0.0-pg16`. `surya db migrate` applied all 10 migrations, and
   `surya db create-tenant --name acme --env prod=prod --env dev=dev` created 1 tenant and
   2 environments. That gave 24 tables with ENABLE + FORCE RLS, and `surya_app` NOBYPASSRLS.
2. `pg_upgrade --check` to 18 failed on checksums as described, then passed with
   `initdb --no-data-checksums`. `pg_upgrade` completed.
3. PostgreSQL 18.7 started with `ssl_groups` as above. The data survived: vector 1.0.0,
   1 tenant, 2 environments, 24 FORCE-RLS tables, and `surya_app` still NOBYPASSRLS.
   `surya tls check --required` reported X25519MLKEM768, post-quantum: yes.
4. The repository's suites ran against a PostgreSQL 18 server with the `scripts/pg-test.sh` auth
   setup. `go test ./internal/... ./contracts/... ./cmd/...`, `-tags=rls ./test/rls/...` and
   `-tags=integration ./test/integration/...` all passed. `TestPostgresLink` logged "postgres
   negotiated X25519MLKEM768 (hybrid post-quantum: true)".

No SURYA code or migration needs to change for PostgreSQL 18. The work is deployment, CI and
the runbook.

## Upgrade procedure (compose, single node)

1. Back up (`docs/runbooks/backup-restore.md`: `pg_dump -Fc` of `surya` and `temporal`).
2. Raise a global halt (`killswitch-drill.md`), then stop every service except `postgres`.
3. `docker compose stop postgres`.
4. `docker compose run --rm pg-upgrade` (profile `upgrade`). It mounts the old volume read-only
   and a new `pgdata18` volume. It runs `initdb` (with matching checksums), `pg_upgrade --check`,
   then `pg_upgrade`, and exits non-zero on any failure, leaving the old volume as it was.
5. Switch `postgres` to the 18 image, mount `pgdata18` at `/var/lib/postgresql` (the 18 image
   moved `PGDATA` to `/var/lib/postgresql/18/docker`), and add `ssl_groups`. Start it.
6. `vacuumdb --all --analyze-in-stages --missing-stats-only` (18 carries most statistics over).
7. Check with `surya tls check --required postgres://postgres:5432` and `surya db migrate`
   (expect "schema up to date"). Start the services, then lift the halt.
8. After a soak period, the operator deletes the old volume.

**Rollback** before step 8: stop the stack, point `postgres` back to the 1.0.0-pg16 image and the
old volume, and start it. Nothing was written to the old volume.

## Changes once approved

| Area | Change |
|---|---|
| `deploy/compose/compose.yaml` | 18 image by digest, new volume path, `ssl_groups`, `pg-upgrade` service under profile `upgrade` |
| `deploy/pg-upgrade/` | Dockerfile (two pinned stages) and `upgrade.sh` (checksum match, `--check`, copy mode) |
| `Makefile` / `sec-images` | build and scan `surya-pg-upgrade`; air-gap bundle picks it up from compose |
| `scripts/pg-test.sh`, CI | tests run on PostgreSQL 18 (PGDG apt, signed repo key pinned), plus a PostgreSQL 16 job kept until sites have moved |
| `test/upgrade/` (new tag) | the rehearsal above as a test: 16 cluster, migrate, seed, upgrade, assert data, RLS and `tls check --required` |
| `internal/tlspolicy` tests | `TestPostgresLink` asserts hybrid when the server is 18 with `ssl_groups` |
| Docs | `upgrade.md` (procedure and rollback), `post-quantum-tls.md` runbook (PostgreSQL row), this doc's status |
| Compose agentgw config | `post_quantum_tls: required` for the database once the check passes |

Invariants are unchanged: RLS (1, 2), fail closed (6) and the license gate (9). PostgreSQL is
licensed under the PostgreSQL License, and pgvector under PostgreSQL as well.

## Open questions for review

1. **Copy mode or `--link`/`--swap`?** Copy mode makes rollback trivial but needs 2× disk and
   takes longer on big databases. My recommendation is copy mode.
2. **Enable data checksums during the upgrade?** It adds an offline `pg_checksums --enable` pass,
   roughly a full read and write of the data. My recommendation is not in this change; offer it
   as a separate runbook step.
3. **Temporal's own database link.** Compose's Temporal reaches PostgreSQL without TLS settings
   today. Temporal is Go, so it would negotiate hybrid once TLS is on. Should turning that on be
   part of this change or its own issue? My recommendation is its own issue.
