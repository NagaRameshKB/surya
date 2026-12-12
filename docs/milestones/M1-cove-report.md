# M1 — Tier-A Chain-of-Verification Gate Report

Date: 2026-12-12 · Branch: `m1/contracts-rls-auth-secrets-audit` (stacked on M0, PR #1)
Command: `make verify-all` → **exit 0** (`verify-all: PASS`) on PostgreSQL 16.15, Go 1.27.5,
OPA 1.23.2. Design and acceptance criteria: [`M1-design.md`](M1-design.md).

## Step 1 — Draft (delivered)

| Area | Delivered |
|---|---|
| Contracts | 6 Protobuf files (`common`, `environment`, `tool_manifest`, `agent` + `DomainPack`, `trace_event`, `audit_record`), `buf lint` clean, Go generated into `gen/go` with a staleness check; 4 JSON Schemas; `contracts.LoadPack`; `core-ops-demo` reference pack |
| Database | 4 migrations: roles (`surya_owner`/`surya_app`/`surya_auditor`), scope functions, tenants, environments, env-scoped deployments, secret leases, audit ledger; all `ENABLE` + `FORCE` RLS with `USING` + `WITH CHECK` |
| Tenancy | `Principal`, fail-closed `From`, transaction-local `WithTx` |
| AuthN | OIDC discovery, issuer/audience pinning, RS256/ES256/EdDSA only, `azp` allowlist, HTTP middleware |
| AuthZ | `policy/rego/surya/authz`: RBAC + ABAC (tenant/env match, non-prod→prod block, prod MFA, prod deploy only via pipeline, no self-approval, HITL triggers); embedded OPA, fail-closed |
| Secrets | Broker (60–300 s clamp, per-environment backend registry, audit-before-act, revoke by lease/task/expiry), Postgres dynamic-role backend, RFC 8693 token-exchange backend |
| Audit | DB-trigger hash chain under per-tenant advisory lock, immutability triggers, Go verifier, JSONL export, `surya audit verify|export` CLI (exit 3 on tampering) |
| Tests | 7 RLS proofs, 1 end-to-end slice, 36 Rego tests, unit tests on a real throw-away Postgres (`scripts/pg-test.sh`, no Docker) |

## Step 2 — Adversarial questions

| # | Falsification question |
|---|---|
| Q1 | Can tenant A read, insert, update, move or delete tenant B's rows — or can anyone read anything with an unset, empty or malformed scope? |
| Q2 | Can a `testing` environment token obtain a `prod` credential or read `prod` data? |
| Q3 | Can the runtime role switch RLS off, drop/alter policies, become the owner, or redefine the scope function? |
| Q4 | Can audit history be edited, deleted, truncated, reordered or forged — and if a superuser does it, is it detected? |
| Q5 | Can a forged, foreign-key, wrong-issuer, wrong-audience, expired, `alg=none`, HS256-confusion or header-spoofed request authenticate? |
| Q6 | Can a lease outlive 300 s, survive revocation or expiry, or leave its credential stored in plaintext? |
| Q7 | Does the RLS scope leak to the next user of a pooled connection? |
| Q8 | Can concurrent writers fork the audit chain? |
| Q9 | Can a manifest downgrade a destructive tool, omit `requires_hitl`, or a prod environment disable write approval? |
| Q10 | Does the authorization layer fail open on policy errors or malformed results? |
| Q11 | Do the tests actually detect regressions, or do they pass vacuously? |
| Q12 | Do the new dependencies pass the license gate? |

## Step 3 — Proof by execution

**Q1, Q3 — `make test-rls`** (connected as `surya_app`)
```
--- PASS: TestCatalogInvariants          (every surya.* table: RLS on, FORCE on, not owned by app)
--- PASS: TestUnsetOrEmptyScopeSeesNothing (0 rows from all 5 tables; malformed GUC raises)
--- PASS: TestCrossTenantIsolation       (B rows: update 0, delete 0, insert-as-B and move-to-B rejected)
--- PASS: TestEnvironmentIsolation       (testing sees only testing; composite FK blocks env/tenant mix)
--- PASS: TestAppRoleCannotEscape        (row_security off, DISABLE/NO FORCE RLS, DROP/CREATE POLICY,
                                          SET ROLE owner, redefine current_tenant(), INSERT tenant: all fail)
ok  github.com/NagaRameshKB/surya/test/rls
```
**Answer: no.**

**Q2 — `make test-int` + secrets tests**
```
--- PASS: TestVerticalSlice              (testing token → prod lease: 403; prod w/o MFA: 403;
                                          viewer: 403; prod admin + MFA: 200; TTL clamped to 300 s)
--- PASS: TestTestingCannotReachProd     (explicit prod env → ErrScope; prod-only backend → ErrNoBackend;
                                          prod backend minted 0 credentials)
```
**Answer: no.** Backends are keyed by the verified principal's `(tenant, environment)`; there is no
wildcard registration.

**Q4, Q8 — audit tests + `make test-rls`**
```
--- PASS: TestAuditLedgerIsAppendOnly    (UPDATE/DELETE/TRUNCATE fail for app, owner and superuser;
                                          caller-supplied seq/hash/time ignored)
--- PASS: TestAuditScopeRules            (testing cannot write prod events; auditor cannot write)
--- PASS: TestVerifyDetectsTampering     (payload/actor/time/env edit, delete, reorder, relinked
                                          forgery, foreign tenant, bad genesis)
--- PASS: TestAnchorDetectsTruncationAndRewrite
--- PASS: TestSuperuserTamperingIsDetected (superuser disables triggers + edits → detected; tail
                                          delete → detected with anchor)
--- PASS: TestConcurrentAppendsNeverFork (40 concurrent writers → seq 1..40, chain verifies)
--- PASS: TestAuditVerifyAndExport       (CLI: OK / exit 3 on edited, truncated or garbage export)
```
**Answer: in-database changes are blocked; out-of-band changes are detected.** Tail truncation
by a superuser is detectable only against an external anchor (`--expect-head`).

**Q5 — `internal/authn`**
```
--- PASS: TestVerifyRejects   (wrong issuer, foreign key, wrong audience, expired, missing/bad
                               tenant, bad env kind, missing env, azp not allowed, alg none,
                               HS256 confusion, garbage, tampered payload → all ErrUnauthenticated)
--- PASS: TestMiddleware      (no/Basic/bad token → 401; X-Surya-Tenant header ignored)
```
**Answer: no.**

**Q6 — `internal/secrets`**
```
--- PASS: TestClampTTL
--- PASS: TestIssueScopesAndClampsAndAudits (1 h request → 300 s; no plaintext in secret_leases)
--- PASS: TestPostgresRolesLifecycle (valid login; wrong password rejected under SCRAM; login after
                                      VALID UNTIL rejected; login after revoke rejected; idempotent)
--- PASS: TestRecordFailureRevokesCredential (DB write fails → minted credential revoked)
--- PASS: TestRevokePaths (double revoke, cross-env revoke → not found; reaper surfaces backend errors)
--- PASS: TestTokenExchange (token outliving lease refused and revoked; unlisted target refused)
```
**Answer: no.**

**Q7 — `--- PASS: TestWithTxScopesAndNeverLeaks`** (pool of 1 connection: after commit, GUC is
empty and 0 rows visible). **Answer: no.**

**Q9 — `--- PASS: TestToolManifestRules`, `TestEnvironmentProdRequiresApproval`,
`TestLoadPackRejects`** (destructive-read, destructive-without-HITL, missing `requires_hitl`,
unknown `access_mode`, `http://` server, self-annotation fields, prod without approval: all
rejected). **Answer: no.**

**Q10 — `--- PASS: TestBrokenPolicyFailsClosed`** (undefined, non-object, missing field,
allow-with-reasons, runtime error, malformed result set → deny + error). **Answer: no.**

**Q11 — mutation testing** (each mutation applied, suite run, change reverted)
```
drop FORCE RLS on agent_deployments    -> FAIL TestCatalogInvariants
environments policy USING (true)       -> FAIL TestUnsetOrEmptyScopeSeesNothing
drop env predicate on secret_leases    -> FAIL TestRevokePaths
trigger hash omits actor               -> FAIL 4 audit tests
grant UPDATE + policy on audit, drop trigger -> FAIL TestAuditLedgerIsAppendOnly
TTL clamp disabled                     -> FAIL TestClampTTL, TestIssueScopesAndClampsAndAudits
authz: drop MFA rule                   -> FAIL TestDenials
```
**Answer: 7 of 7 mutations caught.**

**Q12 — `make sec-license`**: `ok 67 third-party components in SBOM, 0 denied` (after Step 4).

**Gates — `make verify-all`**
```
lint: ok   (gofumpt, vet incl. tagged suites, staticcheck, buf lint, check-gen, opa, regal)
ok   coverage 91.6% (>= 85%)   internal/: audit 95.1 · authn 97.8 · authz 100 · secrets 89.4 ·
                               tenancy 97.0 · dbmigrate 79.4 · contracts 87.0 · cmd/surya 92.3
PASS: 36/36  ok rego coverage 100%
tooling tests: 32 passed, 0 failed
gosec (generated code excluded): no issues · gitleaks: no leaks (tree + 3 commits)
govulncheck: No vulnerabilities found · trivy vuln: 0 HIGH/CRITICAL
verify-all: PASS
```

## Step 4 — Reconcile: discrepancies found and fixed

| Found by | Discrepancy | Fix |
|---|---|---|
| License gate | 7 Go modules carried `sha256:` license terms (unclassified files) and 1 used `MIT-0` | Inspected each: 6 Apache NOTICE files + 1 Go source file misdetected as a NOTICE. Added a reviewed-hash list (a changed file gets denied again) and `MIT-0` to the allowlist (**needs your confirmation**, D1-class) |
| RLS test | Owner-role UPDATE/DELETE on the ledger "succeeded" | It touched 0 rows: the owner has no UPDATE/DELETE policy, so FORCE RLS hides every row. The test now asserts 0 rows affected and an unchanged ledger, and the superuser path proves the triggers |
| gosec | G703 path traversal on `--file`; G103 `unsafe` in generated protobuf code | CLI path cleaned and justified (operator reads their own file); generated code excluded with `-exclude-generated` |
| govulncheck | Failed to load packages: analyser saw an older stdlib | Makefile puts the module's Go toolchain first on `PATH` |
| Design | Claimed RFC 8785 JCS for audit payloads | Corrected: deterministic JSON, and the hash covers the stored bytes (JCS where third parties must reproduce bytes, i.e. Agent Cards, M3) |
| Scope | Crypto-erasure was mapped to M1 | Moved to M2 together with PII redaction (control map updated) |

## Honest limits

- **DAST** stays `PENDING(M2)`: M1 ships middleware and a CLI, but no network API. The first
  served API is the LLM gateway in M2.
- **`buf breaking`** is `PENDING` until contracts exist on `main`. The first merge sets the baseline.
- **RFC 9207 `iss` checks** belong to the browser authorization-code flow (console, M6). M1
  verifies bearer tokens with exact issuer pinning.
- **Secret Broker admin credential**: the Postgres backend's own admin connection is still a
  configured credential. It becomes a SPIFFE-issued short-lived identity with the sandbox work in M3.
- **Signed audit anchors** (publishing `--expect-head` values signed by the release key) arrive
  with the signing service in M5. Today anchors must be recorded out of band.
- `internal/dbmigrate` coverage is 79.4%: the remaining branches are I/O errors. The aggregate
  gate is 91.6%.

**Gate status: APPROVED by Ram on 2026-12-12, including `MIT-0` on the allowlist. Milestone 2 may start.**
