# M0 — Architecture, Threat Model & Build-Time Reasoning (Rule 23a)

Status: **DRAFT FOR GATE REVIEW** · Stack: [`../architecture/oss-stack.md`](../architecture/oss-stack.md)
· Gate report: [`M0-cove-report.md`](M0-cove-report.md) · Compliance map:
[`../compliance/control-map.md`](../compliance/control-map.md)

## 0. Protocol baselines (verified 2026-12-12)

- **MCP `2026-07-28`:** stateless (no `initialize` handshake, no `Mcp-Session-Id`); per-request
  `_meta` carries version/client/capabilities; Streamable HTTP requires `Mcp-Method` / `Mcp-Name`
  headers; MRTR (`resultType: "input_required"`) replaces server-initiated elicitation/sampling;
  list results carry `ttlMs` + `cacheScope`; tasks are the `io.modelcontextprotocol/tasks`
  extension (`tasks/get`, `tasks/update`); clients MUST validate RFC 9207 `iss`; CIMD replaces DCR.
- **A2A `v1.0`:** card at `/.well-known/agent-card.json`; `signatures` = JWS (RFC 7515) over RFC 8785
  JCS payload; `supportedInterfaces` list; `TASK_STATE_*` lifecycle incl. `AUTH_REQUIRED`;
  `A2A-Version: 1.0`; task reads must not leak existence across callers.

## 1. Planes and component boundaries

```
             ┌──────────────── Governance plane ────────────────┐
 Git/GitHub ─▶ Release Mgr ─ Artifact Signer ─ Prompt Registry   │ Audit Ledger (hash chain)
             │ Env Manager ─ Tool Registry (signed) ─ Policy (OPA)│ Supervisory Governor
             └───────────────────────────────────────────────────┘ Intent Sentinel
 Users ─OIDC─▶ Envoy edge ─▶ API (Connect) ─▶ Control plane: Orchestrator (Temporal workflows)
                                  │             Kill Switch ─NATS─▶ every data-plane process
                                  ▼
             ┌──────────────── Data plane ──────────────────────┐
             │ LLM Gateway+Router+Cache ─▶ vLLM/Ollama/cloud      │
             │ MCP Gateway ─▶ Sandbox Mgr ─▶ gVisor/Kata sandbox  │◀─ Secret Broker (leases)
             │ A2A Gateway ◀─▶ peer agents (JWS cards, OBO)        │
             └───────────────────────────────────────────────────┘
 Storage: Postgres(+pgvector, RLS) · Valkey · NATS JetStream · S3 (SeaweedFS) · OTel → Jaeger/Prom
```

| Module (`internal/…`) | Owns | Must NOT | Key failure mode → behaviour |
|---|---|---|---|
| `tenancy` | request context `{tenant, env, user, roles, trust}` | be bypassed by any handler | missing context → reject (fail closed) |
| `authn` / `authz` | OIDC RP, JWT validation, RBAC+ABAC via OPA | cache decisions across tenants | IdP down → existing short tokens valid until expiry; no new sessions |
| `secrets` | lease issue/renew/revoke, backends | persist plaintext secrets | backend down → tool calls fail closed, never fall back to static creds |
| `audit` | append-only SHA-256 hash chain, verifier | allow UPDATE/DELETE (DB grants + trigger) | write failure → the governed action aborts (audit-before-act) |
| `registry/tools`, `registry/prompts` | signed manifests, authoritative `access_mode`, `requires_hitl`, prompt hashes | trust MCP server self-annotations | signature/hash mismatch → quarantine + abort |
| `orchestrator` | Temporal workflows: plan, Tier-B CoVe, HITL checkpoints | execute tools directly | worker crash → Temporal replay, idempotency keys prevent double side effects |
| `llmgw` (`router`, `cache`) | provider adapters, failover, routing, 2-tier cache | serve cache across partition key | provider down → circuit breaker → next tier; budget exhausted → degrade/deny |
| `mcpgw` / `a2agw` | protocol termination, L7 inspection, OBO exchange | forward untrusted output as instructions | peer card invalid → refuse delegation |
| `sandbox` | ephemeral runtime + netpol + lease injection | outlive task or kill signal | orphan detector reaps after TTL |
| `killswitch` | dual-scope halt, fan-out, lease revocation | depend on Postgres in the hot path | NATS partition → local deny-new-work timer (fail closed after 1 s heartbeat loss) |
| `governor` / `sentinel` | sliding-window anomaly, full-flow intent scoring | be controllable by tenants' agents | sentinel unavailable → write tools require HITL |
| `release` / `envmgr` | GitHub OIDC/webhooks, bundles, promotion, rollback | rebuild between envs | digest mismatch → promotion refused |

Domain packs (`domain-packs/<name>/`) are **data only**: agent specs, prompts, tool manifests,
policies, schemas — validated against `contracts/jsonschema/domainpack.v1.json` (M1). The core
never imports a domain pack; `core-ops-demo` proves this (M1–M3 acceptance).

## 2. Isolation invariants (testable)

- **I1 Tenant:** every tenant-owned table has `tenant_id NOT NULL`, `ENABLE` + `FORCE ROW LEVEL
  SECURITY`, policy `tenant_id = current_setting('surya.tenant_id')::uuid`; the app role is
  `NOSUPERUSER NOBYPASSRLS` and does not own tables. Unset GUC → zero rows (not error-then-bypass).
- **I2 Environment:** `environment_id` is part of every RLS predicate for env-scoped data, every
  secret lease, cache key, object prefix (`s3://…/<tenant>/<env>/…`) and NATS subject
  (`surya.<tenant>.<env>.>`). A `testing` token's audience/claims cannot mint `prod` leases.
- **I3 Cache:** key = `HMAC(k_tenant, tenant‖env‖role_scope‖commit_sha‖policy_version‖input)`;
  semantic-cache vectors stored in an RLS table filtered by the same tuple before similarity;
  `write`-mode tool results are never cached or replayed.
- **I4 Prompt immutability:** runtime loads the system prompt by `(agent, commit_sha)`, recomputes
  SHA-256, verifies the signature from the release key; mismatch → abort + audit.
- **I5 Tool authority:** `access_mode`/`destructive`/`requires_hitl` come only from the signed
  registry entry pinned at promotion; MCP `tools/list` annotations are advisory and diffed.
- **I6 Least privilege:** leases default 60 s, max 300 s, scoped to `(task_id, tool, target)`.
- **I7 Halt:** a halt record is authoritative for any work tagged with a halted scope; new work
  checks a local bitmap (O(1)), updated via NATS within the SLA.

## 3. Trust boundaries

| ID | Boundary | Crossing | Control |
|---|---|---|---|
| TB1 | Internet/corp → edge | user HTTP, webhooks | TLS 1.3, OIDC JWT (RFC 9207 `iss`), HMAC-SHA256 webhook sig, rate limits |
| TB2 | edge → services | internal RPC | mTLS via SPIFFE SVIDs, OPA `ext_authz` |
| TB3 | services → Postgres/Valkey/NATS/S3 | data | per-service creds (short-lived), RLS, subject ACLs, prefix policies |
| TB4 | control plane → LLM providers | prompts out, completions in | egress allowlist, PII redaction, completions = **untrusted** |
| TB5 | MCP gateway → sandbox → tool targets | tool calls | gVisor/Kata, default-deny netpol, leases, L7 inspection |
| TB6 | A2A peers ↔ SURYA | delegation | JWS-signed cards, trust list of signer orgs, OBO token exchange, depth limit |
| TB7 | GitHub → release pipeline | definitions, prompts, policies | branch protection, CODEOWNERS, signed commits/bundles, digest pinning |
| TB8 | operator console → kill switch/HITL | privileged actions | step-up auth (OIDC `acr`), dual control for global halt, audit |

## 4. STRIDE threat model

| # | Threat (STRIDE) | Target | Mitigation | Proven by (milestone) |
|---|---|---|---|---|
| S1 | **Spoofing** — forged/foreign-issuer OIDC token (mix-up attack) | API | `iss` + `aud` + `azp` pinning, RFC 9207 validation, JWKS pinning, short TTL | M1 authn tests |
| S2 | Spoofing — fake A2A peer card | A2A | JWS over JCS, signer trust list, `jku` allowlist | M3 a2agw tests |
| S3 | Spoofing — forged GitHub webhook | release | HMAC-SHA256 constant-time compare, delivery-ID replay cache | M5 |
| S4 | Spoofing — rogue MCP server impersonating a registered one | MCP | CIMD + pinned server identity in registry, mTLS where available | M3 |
| T1 | **Tampering** — edit system prompt at runtime | prompts | signed hash registry, verify-before-load (I4) | M4 |
| T2 | Tampering — MCP description downgrades `write`→`read` | tool registry | registry authority (I5), annotation diff → quarantine | M3 |
| T3 | Tampering — rewrite audit history | audit | hash chain + DB grants (INSERT only) + periodic signed anchors | M1 verifier CLI |
| T4 | Tampering — swap artifact between `testing` and `prod` | release | promote by digest, cosign verify at deploy | M5 |
| T5 | Tampering — compromised CI tool / Action (cf. Trivy 2026) | supply chain | SHA-pinned Actions, checksum-locked tools, least-privilege `GITHUB_TOKEN` | **M0** |
| R1 | **Repudiation** — reviewer denies approving a write | HITL | approval = signed audit record with OIDC subject, `acr`, diff hash | M3 |
| R2 | Repudiation — operator denies global halt | kill switch | dual control + audit | M4 |
| I1t | **Info disclosure** — cross-tenant read via SQL | DB | FORCE RLS, non-owner role (I1) | M1 RLS suite |
| I2t | Info disclosure — semantic cache hit across tenant/env/role/version | cache | partitioned key + RLS vector table (I3) | M2 |
| I3t | Info disclosure — PII in traces/CoT | OTel | redaction processor before export, policy-driven | M1/M2 |
| I4t | Info disclosure — task existence leak via A2A `GET /tasks/{id}` | A2A | uniform not-found | M3 |
| I5t | Info disclosure — secrets committed to repo | repo | pre-tool hook + gitleaks in CI | **M0** |
| D1 | **DoS** — trigger storm / recursive A2A loop | runtime | governor sliding windows, delegation depth, per-tenant quotas | M4 |
| D2 | DoS — cost exhaustion via expensive model | FinOps | budget caps per tenant/env, router degrade | M2 |
| D3 | DoS — kill switch unavailable when NATS partitioned | kill switch | heartbeat-loss fail-closed (I7) | M4 |
| E1 | **Elevation** — prompt injection via tool output | agents | structural separation, taint tracking, dual-LLM quarantine, schema-validated outputs | M4 |
| E2 | Elevation — multi-turn goal hijack | agents | full-flow sentinel over whole history + cross-agent graph | M4 |
| E3 | Elevation — sandbox escape / lateral movement | sandbox | gVisor/Kata, no host mounts, default-deny egress, 60 s leases | M3 |
| E4 | Elevation — `testing` credential reaches `prod` | secrets | env-bound audiences, separate broker backends per env (I2) | M1/M5 |
| E5 | Elevation — forbidden-license or malicious dependency enters build | supply chain | deny-by-default license gate, govulncheck, Trivy, SBOM diff | **M0** |
| E6 | Elevation — AI coding agent writes secrets / disables checks | repo | Claude Code pre-tool hook blocks secret writes and edits to gate files without review (CODEOWNERS) | **M0** |

## 5. Failure-mode principles (Rule 5)

Services are stateless (state in Postgres/Temporal/NATS). All external calls: timeout + retry with
jitter + idempotency key + circuit breaker. Security components **fail closed**; convenience
components (cache, router optimisations) **fail open to the safe path** (cache miss, frontier→
local fallback only if trust policy allows).

## 6. M0 acceptance tests (what this gate proves)

| ID | Acceptance criterion | Command |
|---|---|---|
| A1 | `CLAUDE.md` < 200 lines; `AGENTS.md` is a symlink to it | `make check-limits` |
| A2 | No source file ≥ 300 lines | `make check-limits` |
| A3 | License gate: allowlist passes, forbidden/unknown/compound-with-GPL fail; 100 % Rego coverage | `make test-policy` |
| A4 | Every component in the proposed stack passes the gate; every rejected alternative fails | `make sec-license` |
| A5 | Repository SBOM (CycloneDX + SPDX) generated and gated | `make sbom sec-license` |
| A6 | No secrets in tree or history | `make sec-secrets` |
| A7 | Pre-tool hook blocks a write containing a credential and a write to `.env` | `make test-tooling` |
| A8 | All GitHub Actions pinned to 40-char SHAs; workflow token is read-only by default | `make test-tooling` |
| A9 | All downloaded tools verified against `scripts/tools.lock` SHA-256 | `make tools` |
| A10 | SAST / vuln / Trivy scans run clean (zero critical/high) | `make sec-sast sec-vuln` |
| A11 | `make verify-all` exits 0; pending suites (int, RLS, DAST) report `PENDING(Mx)` explicitly, never a silent pass | `make verify-all` |
