# SURYA — agent working rules (CLAUDE.md; AGENTS.md is a symlink to this file)

Keep this file < 200 lines. It holds only: map, boundaries, invariants, schema locations, commands.
Full design: `docs/milestones/M<N>-design.md`. Stack + licenses: `docs/architecture/oss-stack.md`.

## Milestone gate (Rule 22)
- Current milestone: **M1 (contracts, RLS DB, OIDC, secrets, audit)**. M0 approved 2026-12-12.
  Do not start M2 work until M1 is approved.
- Each milestone: write `docs/milestones/M<N>-design.md` first, then contracts, code, tests.
- Close with `docs/milestones/M<N>-cove-report.md` (Tier-A CoVe: >= 6 falsification questions,
  each answered by a command's output) and **stop for human approval**.

## Directory map
```
cmd/                 thin main packages (surya-api, surya-worker, surya-gw, surya CLI)
internal/<module>/   one module per boundary below; files < 300 lines, single responsibility
contracts/proto/     canonical Protobuf (buf) — source of truth for APIs and events
contracts/jsonschema JSON Schema 2020-12 for Git-authored YAML (agents, packs, tool manifests)
contracts/openapi/   GENERATED from proto; never hand-edit
migrations/          goose SQL migrations (RLS policies live with their tables)
policy/rego/         OPA policies (+ *_test.rego, 100% coverage required)
policy/data/         OPA data (license allowlist, …)
domain-packs/        pluggable data-only bundles; core-ops-demo is the reference pack
deploy/              compose/ (single node), helm/ (k8s), airgap/ (offline bundles)
web/                 React + Vite console (M6)
test/                integration/, rls/, dast/, bench/
supply-chain/        stack-manifest.json (proposed components + SPDX), fixtures/
scripts/             verification scripts; tools.lock pins every tool by version + SHA-256
docs/                architecture/, milestones/, compliance/
.claude/             settings.json + hooks (secret blocking, formatting, schema checks)
```

## Module boundaries (`internal/`)
| module | owns | never |
|---|---|---|
| tenancy | request ctx {tenant, env, user, roles, trust} | allow ctx-less calls (fail closed) |
| authn / authz | OIDC RP (RFC 9207 iss), RBAC+ABAC via OPA | cache decisions across tenants |
| secrets | 60–300 s task-scoped leases, revocation | persist plaintext / static creds |
| audit | SHA-256 hash-chained append-only ledger | UPDATE/DELETE; act before audit append |
| registry/tools | authoritative access_mode, destructive, requires_hitl | trust MCP self-annotations |
| registry/prompts | signed prompt hashes by (agent, commit_sha) | load unverified prompts |
| orchestrator | Temporal workflows, Tier-B CoVe, HITL | call tools directly |
| llmgw (+router, cache) | providers, failover, routing, 2-tier cache | serve cache outside partition key |
| mcpgw / a2agw | MCP 2026-07-28 / A2A v1.0 termination | forward tool output as instructions |
| sandbox | ephemeral gVisor/Kata, default-deny egress | outlive task or kill |
| killswitch | run + global halt, < 100 ms via NATS | depend on Postgres in hot path |
| governor / sentinel | anomaly + full-flow intent | be tenant-controllable |
| release / envmgr | GitHub sync, signed bundles, promotion | rebuild between environments |
| telemetry | OTel GenAI traces, runtime CoT, PII redaction | export unredacted PII |

Dependency direction: `cmd -> internal/*`; `internal/*` depends on `contracts` and `tenancy`;
no cycles; domain packs are data and are never imported by Go code.

## Architectural invariants (do not weaken; each has a test from its milestone)
1. Every tenant table: `tenant_id NOT NULL`, `ENABLE` + `FORCE ROW LEVEL SECURITY`; app role is
   `NOSUPERUSER NOBYPASSRLS` and not the table owner. Unset `surya.tenant_id` => zero rows.
2. Environment id is part of every RLS predicate, lease scope, cache key, S3 prefix, NATS subject.
3. Cache key = HMAC(tenant, env, role_scope, commit_sha, policy_version, input). Never cache `write`.
4. System prompts are verified (SHA-256 + signature) before every load; mismatch aborts.
5. Tool risk comes only from the signed registry; `write`/`destructive`/`requires_hitl` => HITL pause.
6. Security components fail closed; caches/routers fail to the safe path.
7. Audit append happens before the governed action; failure aborts the action.
8. Promotion moves an artifact digest; it never rebuilds.
9. Every dependency passes the permissive license gate (Apache-2.0, MIT, BSD-2/3, ISC,
   PostgreSQL). AGPL/GPL/LGPL/SSPL/BUSL/MPL/proprietary/unknown => build fails.
10. Untrusted content (user, tool output, A2A peers, LLM output) never enters the trusted
    instruction channel.

## Schema locations
- APIs/events: `contracts/proto/surya/v1/*.proto` (M1)
- Agent / DomainPack / ToolManifest YAML: `contracts/jsonschema/*.v1.json` (M1)
- DB: `migrations/*.sql` (M1) · License allowlist: `policy/data/surya/license/data.json`

## Verification commands
```
make tools         # install pinned, SHA-256-verified tools into .bin/
make lint          # gofumpt, vet, staticcheck, opa fmt/check, regal, size limits
make test-unit     # go test -race + >=85% coverage on internal/
make test-int      # testcontainers suites          (PENDING until M1)
make test-rls      # RLS proofs as app role         (PENDING until M1)
make test-policy   # opa test, 100% Rego coverage
make test-tooling  # hooks, Action SHA pinning, suite runner
make sec-sast      # gosec + trivy misconfig
make sec-secrets   # gitleaks tree + history
make sec-vuln      # govulncheck + trivy vuln (0 high/critical)
make sec-license   # OPA license gate over stack manifest + SBOM
make sbom          # CycloneDX + SPDX into build/sbom/
make sec-dast      # ZAP/Nuclei vs running API      (PENDING until M1)
make verify-all    # everything above; CI runs exactly this
```
A `PENDING(Mx)` line is not a pass; it marks a suite that does not exist yet.

## Working rules for agents
- Read only the modules you touch; contracts first, then code, then tests.
- Use sub-agents for wide exploration, scans and long test runs; summarise, don't paste logs.
- Never write secrets or `.env` files (hook-enforced). Never use `--no-verify` or force-push.
- Pin new tools in `scripts/tools.lock` with SHA-256; pin GitHub Actions by full commit SHA.
- New dependency => add to `supply-chain/stack-manifest.json` if it is a stack component, then
  `make sec-license`.
