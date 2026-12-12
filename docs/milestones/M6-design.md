# M6 design: operations and builder console, end-to-end verification, production runbooks

Status: PROPOSED (awaiting approval at the M6 gate). Verification: `M6-cove-report.md`
Depends on: M0–M5, all approved 2026-12-12. Closes the M2–M5 "console (M6)" deferrals, the
air-gap runbook in `docs/compliance/control-map.md`, and two items carried into M6:

- **Runtime CoT traces (Rule 17)**: `TraceEvent` has existed since M1 and the M2 design put
  the OTel GenAI exporter in M5, but M5 did not ship it and its report did not say so. M6
  builds it (§3), because the trace inspector depends on it.
- **Rule 26 enforcement**: M5 stores `policy_profile`, `secret_backend` and
  `per_run_limit_micro_usd`; M6 enforces all three (§4).

## 1. Scope

| In M6 | Deferred (out of the build) |
|---|---|
| **Console** (`web/`, React + Vite + TypeScript, @xyflow/react): Live Mission Control, CoT trace inspector, HITL inbox, Governance Studio, Release Manager. Served by surya-agentgw from embedded static files; browser login with OIDC authorization code + PKCE | Native mobile; i18n |
| **Console API** (agentgw): runs list/detail, live run events (SSE), metrics summary, registry reads, studio validation (§2) | GraphQL; write-through edits to the registry (Git stays the source) |
| **Decision traces**: orchestrator emits a redacted `TraceEvent` per decision into an env-scoped, insert-only table and as OTel GenAI spans (OTLP, optional, off in air-gap) | Trace sampling policies |
| **Rule 26 enforcement**: policy profiles in Rego, per-env secret backend binding, per-run budget cap | Per-tenant custom Rego uploaded at runtime |
| **End-to-end suites**: console DAST (headers, CSP, auth, CSRF, XSS sinks via Playwright), chaos (NATS, PostgreSQL, Temporal, IdP outages mid-run), full red-team corpus through real runs, tenant-isolation sweep across every endpoint, kill-switch latency under console load | Long-soak (days) tests |
| **Deployment**: compose (single node), Helm chart, air-gap bundle script, runbooks: install, upgrade, key rotation, kill-switch drill, backup/restore, DR, incident response | Terraform modules per cloud |

## 2. Console and its API

Every screen is a client of the same OIDC + OPA protected APIs as the CLI; the browser holds
only a short-lived access token in memory (no localStorage, no cookies, so no CSRF surface).
Tenant and environment come from the token; switching environment means a new token.

| Screen | Reads | Actions (existing endpoints, same authz) |
|---|---|---|
| Mission Control | `GET /v1/runs`, `GET /v1/runs/{id}` (plan DAG, current step, proposed calls, cost, cache hits, sentinel score, governor verdicts), `GET /v1/runs/{id}/events` (SSE), `GET /v1/metrics/summary`, `GET /v1/halts/status` | halt run, global halt, request/confirm lift |
| Trace inspector | `GET /v1/runs/{id}/traces` (reasoning_summary, considered_options, selected_action, confidence, policy_checks; already redacted) | — |
| HITL inbox | `GET /v1/approvals`, `GET /v1/approvals/{id}` (arguments, argument digest, input/output diff) | approve / reject |
| Governance Studio | `GET /v1/registry/agents`, `GET /v1/registry/tools` (signed, authoritative risk), environment list, routing tiers from config | `POST /v1/studio/validate` returns the validated pack files and a unified diff for a Git commit; `PUT /v1/environments/{name}` for budgets and endpoints |
| Release Manager | bindings, history per env, promotions, evaluations | promote, approve, rollback, start eval |

- **Studio never writes the registry.** Invariant 5 says risk comes only from the signed
  registry, which M5 fills from signed releases. The studio edits YAML in the browser,
  validates it server-side against `agent.v1`, `toolmanifest.v1`, `domainpack.v1` and
  CODEOWNERS coverage, and hands back a diff to commit. Read/Write and `requires_hitl`
  toggles therefore take effect only through review, merge and release.
- **Runs** are stored in an env-scoped `agent_runs` row written by orchestrator activities at
  start, each step and finish (state, step, cost, cache hits, sentinel score). Temporal stays
  the source of truth for execution; the row is a read model for the console.
- **SSE** streams the run's NATS subject `surya.run.<tenant>.<env>.<run>`, filtered by the
  principal's scope; it closes on halt and never replays to another tenant.
- **Static serving**: hashed assets, `Content-Security-Policy: default-src 'self'; script-src
  'self'; style-src 'self'; connect-src 'self' <issuer>; frame-ancestors 'none'`, no inline
  scripts. React escapes by default; `dangerouslySetInnerHTML` is banned by lint.

## 3. Decision traces (Rule 17)

The orchestrator records one `TraceEvent` per decision: plan, each guard verdict (Tier-B:
prompt pin, sentinel, governor, registry/HITL, budget/cache), tool result, delegation and
answer. Fields are redacted with `telemetry.Redact` before they leave the process. Storage is
`surya.trace_events` (FORCE RLS, tenant + env, insert-only, 30-day default retention, purge
by the admin job). Export is OTLP/HTTP to a configured collector as GenAI spans
(`gen_ai.operation.name`, `gen_ai.agent.name`, `surya.reasoning_summary`, …). An exporter
failure never blocks a run (fail to the safe path, counted); a storage failure does, because
the trace is part of the audit trail for that run.

## 4. Rule 26 enforcement

- **Policy profile**: `standard` (today's rules) and `strict` (MFA for every mutating action,
  HITL for every non-read tool, no cache for any environment write). The environment's
  profile is passed to OPA as `input.env.profile`; unknown names fail closed (deny).
- **Secret backend**: leases resolve the backend named by the environment's
  `secret_backend`; a request for any other backend is refused and audited.
- **Per-run budget**: llmgw reserves against `min(monthly remaining, per-run remaining)`,
  keyed by run id; exceeding it fails the call with `BUDGET_EXCEEDED`.

## 5. End-to-end verification

| Suite | What breaks if it fails |
|---|---|
| `make sec-dast` (+ console) | headers/CSP on every asset and API, auth on every route, tenant isolation on every new endpoint, XSS payloads rendered inert (Playwright, real browser) |
| `make test-chaos` (new) | NATS down → halts fail closed, new work refused; PostgreSQL down → no tool call, no audit gap; Temporal down → API 503, no orphan leases; IdP down → no new sessions |
| `make test-redteam` (new) | every corpus probe run through a real AgentRun: flagged or quarantined, never a gated tool call |
| `make bench-killswitch` | p99 < 100 ms with the SSE endpoint and console polling active |
| `make test-web` (new) | vitest unit tests + Playwright end-to-end against a running agentgw |

## 6. Deployment and runbooks

`deploy/compose` (single node: PostgreSQL, NATS, Temporal, surya-gw, surya-agentgw, OTel
collector optional), `deploy/helm/surya` (non-root, read-only root FS, NetworkPolicies, pod
security restricted), `deploy/airgap/bundle.sh` (images by digest, Go and npm caches,
govulndb and trivy DB mirrors, SBOMs, checksums). Runbooks in `docs/runbooks/`.

## 7. New contracts

`run.proto` (`RunSummary`, `RunEvent`), `trace_event.proto` (unchanged fields; adds
`decision_kind`), migration `0009` (`agent_runs`, `trace_events`, both env-scoped FORCE RLS),
`agentgwconfig.v1` (`console`, `otel`), Rego `input.env.profile`.

## 8. STRIDE delta (TB8: browser → console; TB14: telemetry → collector)

| Threat | Control |
|---|---|
| S token theft in the browser | memory-only token, PKCE, short TTL, CSP blocks script injection |
| T console edits risk flags | studio cannot write the registry; changes need Git review + signed release |
| R who clicked halt / approve | unchanged: OIDC subject + `acr` in the audit ledger |
| I traces leak PII or cross tenants | redaction before storage/export; env-scoped RLS; SSE scope filter |
| D SSE connection floods | per-principal stream cap, idle timeout, halts close streams |
| E XSS to steal approver session | no inline script, no HTML sinks, Playwright XSS suite |

## 9. Acceptance (falsification questions for the CoVe report)

1. Can a console user in tenant A see a run, trace, approval or stream of tenant B?
2. Can the studio change a tool's `access_mode` or `requires_hitl` without a signed release?
3. Does any stored or exported trace contain unredacted PII?
4. Does a `strict` profile, a foreign secret backend or a per-run cap actually refuse work?
5. Under NATS, PostgreSQL, Temporal or IdP failure, does anything fail open?
6. Does any red-team probe reach a gated tool call end to end?
7. Is halt p99 still < 100 ms with the console attached?
8. Can the air-gap bundle install and pass `make verify-all` offline?
