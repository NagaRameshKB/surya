# M1 — Contracts, Multi-Tenant DB (RLS), OIDC Auth, Dynamic Secrets & Hash-Chained Audit

Status: **COMPLETE — awaiting gate approval** · Prereq: M0 approved 2026-12-12 (D1–D4 as recommended).
Gate report: [`M1-cove-report.md`](M1-cove-report.md).

## (a) Components, boundaries, failure modes

| Component | Path | Responsibility | Failure → behaviour |
|---|---|---|---|
| Contracts | `contracts/proto/surya/v1`, `contracts/jsonschema`, Go: `contracts/` (embed + validate), `gen/go/` (generated) | Canonical Agent, DomainPack, Environment, ToolManifest, TraceEvent, AuditRecord | invalid manifest → rejected at load, never partially applied |
| Migrations | `migrations/*.sql` (embedded by `migrations/embed.go`), runner `internal/dbmigrate` | schema, roles, RLS, audit triggers; applied by an admin DSN only | partial apply → whole file is one transaction |
| Tenancy | `internal/tenancy` | `Principal` in `context`; `WithTx` sets `surya.tenant_id` / `surya.environment_id` **transaction-locally** (`set_config(..., true)`) so pooled connections cannot leak scope | no principal → `ErrNoPrincipal` (fail closed) |
| AuthN | `internal/authn` | OIDC bearer verification: issuer + audience pinning, alg allowlist (RS256/ES256/EdDSA), `exp/nbf/iat`, `azp`; claim mapping to `Principal` | IdP/JWKS unreachable → no new verifications succeed; nothing cached across issuers |
| AuthZ | `internal/authz` + `policy/rego/surya/authz` | RBAC + ABAC in embedded OPA: tenant/env match, role→action, prod writes need MFA `acr`, `testing` principals never act on `prod` | OPA error/undefined → deny |
| Secret Broker | `internal/secrets` | leases 60–300 s scoped to `(tenant, env, task, tool, target)`; backends: Postgres dynamic roles, RFC 8693 token exchange; lease metadata (never the credential) in `secret_leases` under RLS; revoke by lease/task/scope; reaper | backend error → no credential, never a static fallback; revoke failures are retried and surfaced |
| Audit ledger | `internal/audit`, table `audit_records`, `cmd/surya audit verify` | per-tenant SHA-256 hash chain computed **in the database trigger** under a per-tenant advisory lock; UPDATE/DELETE/TRUNCATE blocked by triggers + grants; Go verifier recomputes independently | append failure → governed action aborts (callers append first) |

## (b) STRIDE delta for M1 (extends M0 §4)

| Threat | Mitigation in M1 | Test |
|---|---|---|
| S1 forged token / wrong issuer / `alg=none` / HS256 key confusion | issuer+aud pinning, asymmetric alg allowlist, JWKS from pinned issuer only | `internal/authn` tests |
| S1b tenant claim spoofing (token for tenant A used with header for tenant B) | tenant comes only from the verified token, never from headers/body | authn + authz tests |
| T3 audit rewrite / delete / truncate / reorder | DB trigger chain + blocking triggers + `INSERT, SELECT` only grants; verifier detects payload edit, reorder, gap; `--expect-head` anchor detects tail truncation | `test/rls` audit cases, verifier unit tests |
| I1t cross-tenant/env read or write via SQL | `ENABLE` + `FORCE` RLS with `USING` **and** `WITH CHECK`; app role `NOSUPERUSER NOBYPASSRLS`, not owner; unset/empty GUC → zero rows | `test/rls` |
| I1t GUC leakage across pooled connections | `set_config(..., is_local => true)` inside the transaction only | `test/rls` pool-reuse case |
| E4 `testing` credential reaches `prod` | broker resolves backends by `(tenant, env)` from the verified principal; request env ≠ principal env → deny; Postgres dynamic roles granted only env-specific template role | `internal/secrets` tests + integration |
| E long-lived credential | TTL clamped to [60 s, 300 s]; Postgres role `VALID UNTIL`; revoke drops role and terminates its sessions | integration |
| R1 actor repudiation | every audit row carries actor subject + issuer from the verified token | audit tests |

## (c) Isolation invariants enforced in M1

1. Tenant tables: `tenant_id uuid NOT NULL`; `ENABLE` + `FORCE ROW LEVEL SECURITY`; policies
   `USING` + `WITH CHECK` on `tenant_id = surya.current_tenant()`.
2. Environment-scoped tables add `environment_id = surya.current_environment()`.
3. `surya.current_tenant()` returns NULL for unset or empty GUC, so predicates match nothing.
4. Roles: `surya_owner` (NOLOGIN, owns objects), `surya_app` (LOGIN, NOSUPERUSER, NOBYPASSRLS,
   DML grants only), `surya_auditor` (SELECT on audit only, RLS still applies). Migrations never
   run as `surya_app`.
5. Audit: `surya_app` has `INSERT, SELECT` only; triggers reject UPDATE/DELETE/TRUNCATE for every
   role including the owner. Residual risk: a database superuser can disable triggers — detected by
   external head anchors (`--expect-head`), signed anchors arrive with the signing service (M5).
6. Secrets: the credential exists only in the lease returned to the caller; `secret_leases` stores
   metadata and a SHA-256 of the lease id, never the secret.

## Audit hash preimage (shared by trigger and verifier)

```
hash_n = SHA-256( prev_hash_hex "\n" seq "\n" tenant_id "\n" environment_id|"" "\n"
                  occurred_at_unix_micros "\n" event_type "\n" actor "\n" payload_canonical_json )
prev_hash_1 = 64 × "0"
```
`payload` is stored as deterministic JSON text (sorted keys, no whitespace, no HTML escaping) and
the hash covers exactly the stored bytes, so JSONB re-serialisation never enters the hash and the
verifier needs no canonicaliser. (Full RFC 8785 JCS is used where third parties must reproduce
bytes, i.e. A2A Agent Cards in M3.)

## (d) Acceptance tests

| ID | Criterion | Command |
|---|---|---|
| B1 | Proto lint passes; generated Go is up to date | `make lint` (`buf lint`, `check-gen`) |
| B2 | JSON Schemas compile; `core-ops-demo` pack validates; invalid manifests (write tool without `requires_hitl` field, unknown `access_mode`) rejected | `make test-unit` |
| B3 | Tenant A cannot SELECT/INSERT/UPDATE/DELETE tenant B rows; unset GUC → 0 rows; app role cannot `SET row_security = off`, `ALTER TABLE … DISABLE RLS`, or read as owner | `make test-rls` |
| B4 | `testing` scope cannot read `prod` rows nor obtain `prod` leases | `make test-rls`, `make test-int` |
| B5 | Audit UPDATE/DELETE/TRUNCATE fail for app and owner; verifier detects edit, gap, reorder, truncation-with-anchor | `make test-rls`, `make test-unit` |
| B6 | Bad issuer, bad audience, expired, `alg=none`, HS256, missing tenant claim → rejected | `make test-unit` |
| B7 | Authz Rego 100 % coverage; prod write without MFA denied | `make test-policy` |
| B8 | Lease TTL clamped to [60, 300] s; Postgres dynamic role can log in, then cannot after revoke/expiry | `make test-int` |
| B9 | ≥ 85 % coverage on `internal/`; all new deps pass the license gate | `make test-unit`, `make sec-license` |
