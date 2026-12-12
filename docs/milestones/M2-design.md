# M2 design: LLM gateway, partitioned cache, cost/trust router

Status: APPROVED 2026-12-12 (Ram, "Approve M2 as recommended": Anthropic adapter over raw HTTP, no SDK)
Depends on: M1 (tenancy, authn, authz, audit, secrets): approved 2026-12-12.

## 1. Scope

| In M2 | Deferred |
|---|---|
| Provider-agnostic gateway: OpenAI-compatible (vLLM, Ollama, llama.cpp, LM Studio, OpenAI) and Anthropic Messages | Tool calling through the gateway (M3, with the MCP gateway) |
| Streaming and non-streaming; failover with circuit breakers; retry only before the first token | Verified system prompts from the prompt registry (M3) |
| Exact + semantic response cache and action-plan cache, partitioned by `HMAC(tenant, env, role_scope, commit_sha, policy_version)` | Valkey L1 tier (M5 perf work; Postgres is the only tier now) |
| Per-tenant data keys (AES-256-GCM) with crypto-erasure | KMS/HSM-backed KEK (adapter interface only) |
| FinOps budgets: atomic reserve, reconcile, release | Chargeback reports (M6 console) |
| Router: tier by complexity, latency SLA, remaining budget, input trust | Learned router (needs M5 telemetry) |
| PII redaction for logs and audit payloads | OTel GenAI exporter (M5) |
| `cmd/surya-gw`: OpenAI-compatible `/v1/chat/completions` behind OIDC + OPA | ZAP/Nuclei against the web console (M6) |
| First DAST suite (`test/dast`), run by `make sec-dast` | |

## 2. Components and request path

```
client ─TLS─> surya-gw (httpapi)
   1 body limit 1 MiB, strict JSON, security headers
   2 authn.Middleware ─> tenancy.Principal (only source of tenant/env/roles)
   3 authz.Decide("llm.invoke")                    fail closed
   4 classify input trust (user | tainted); reject caller `system`/`developer` roles
   5 cache.Lookup(partition, request)  exact, then semantic (if trust = user)
         hit ─> audit "llm.cache_hit" ─> respond
   6 router.Route(complexity, SLA, budget headroom, trust) ─> ordered candidates
   7 budget.Reserve(worst-case cost of first candidate)   fail closed
   8 audit.Append "llm.invoke" (digest, model, tier, trust, reserve)  BEFORE the call (inv. 7)
   9 failover.Do(candidates): breaker per model; retry next candidate only before 1st token;
      halt hook checked before the call and on every streamed chunk
  10 budget.Reconcile(actual usage) ; audit "llm.complete"
  11 cache.Store (only: trust = user, non-tool request, finish = stop)
```

Packages (each file < 300 lines):

| Package | Responsibility |
|---|---|
| `internal/llmgw` | `Provider` interface, OpenAI-compatible client, Anthropic Messages client, breaker, failover, `Gateway` (steps 3-11) |
| `internal/llmgw/cache` | partition and entry keys, per-tenant DEK envelope, exact/semantic store, action-plan cache |
| `internal/llmgw/router` | complexity scoring and candidate selection |
| `internal/llmgw/budget` | Postgres-backed reserve/reconcile/release |
| `internal/llmgw/httpapi` | HTTP handler, request decoding, SSE writer |
| `internal/telemetry` | PII redaction (`Redact`) |
| `internal/llmgw/gwconfig` | config load (JSON-Schema validated) and wiring |
| `cmd/surya-gw` | thin main: flags, pool, OIDC verifier, `http.Server` with timeouts, graceful shutdown |

## 3. Contracts (first)

- `contracts/proto/surya/v1/llm.proto`: `ModelTier`, `InputTrust`, `ModelSpec`, `LlmInvokeEvent`
  (audit payload shape), `BudgetReservation`.
- `contracts/jsonschema/gatewayconfig.v1.json`: the `surya-gw` YAML. Provider credentials are
  referenced by environment variable or file name; a literal key in the file fails validation.
- `policy/rego/surya/authz`: new action `llm.invoke` for `developer`, `operator`,
  `tenant_admin` and a new `agent_runtime` role.
- External API: the OpenAI Chat Completions subset (`model`, `messages[role,content]`,
  `max_tokens`/`max_completion_tokens`, `stream`). Unknown fields → 400.

## 4. Invariants and how M2 holds them

| # | Invariant | Mechanism | Proof (test) |
|---|---|---|---|
| 3 | Cache key = HMAC(tenant, env, role_scope, commit_sha, policy_version, input) | `cache.Partition` length-prefixes each field under a server secret; entry key = HMAC(partition, canonical request). `policy_version` = SHA-256 of the compiled authz policy, so a policy change invalidates the cache. | `cache/key_test.go` changes each field and expects a different key; `test/dast` probes cross-tenant hits |
| 3 | Never cache `write` | Requests with tools are not cached; `PutPlan` resolves every step's risk from the tool registry and rejects `write`, `destructive`, `requires_hitl` and unknown tools | `cache/plan_test.go` |
| 1, 2 | RLS with env predicate | cache, key and budget tables: `tenant_id`, `environment_id`, `ENABLE`+`FORCE` RLS, `USING`+`WITH CHECK` | existing catalog test + `test/rls/llm_test.go` |
| 6 | Fail closed / safe path | authz, budget, audit, halt errors abort. Cache and embedder errors become a miss. The router returns an error rather than an unsafe candidate. | gateway tests with failing fakes |
| 7 | Audit before action | `llm.invoke` appended before any provider call; append failure → 503, provider never called | `gateway_test.go` counts provider calls |
| 10 | Untrusted never in trusted channel | Caller `system`/`developer` roles rejected (until verified prompts, M3). Tool output and tainted input stay in the user turn, wrapped in a data-only envelope. Tainted input routes only to `injection_hardened` models and is never cached. | `router_test.go`, `httpapi` tests, DAST |

## 5. Cache design

- **Partition** `P = HMAC-SHA256(K_cache, lp(tenant) ‖ lp(env) ‖ lp(role_scope) ‖ lp(commit_sha) ‖ lp(policy_version))`,
  where `lp` is a 4-byte length prefix (no field-boundary ambiguity) and `role_scope` is the
  sorted, de-duplicated role list. `K_cache` is a 32-byte server secret.
- **Entry** `E = HMAC-SHA256(P, canonical(model_alias, max_tokens, messages))`.
- **Semantic**: the embedding of the last user turn (pgvector `vector(384)`, HNSW cosine).
  Lookup is restricted to `partition = P AND model_alias = m`. A hit needs similarity at or
  above the threshold (default 0.97, config minimum 0.90). The match then runs only over
  entries whose earlier turns are identical (`context_digest`).
- **Encryption**: each `(tenant, env)` has a random 256-bit DEK, wrapped with AES-256-GCM
  under the KEK. Entries are sealed with AES-256-GCM under the DEK, with `AAD = P ‖ E`, so a row
  copied to another partition fails to open. **Crypto-erasure**: `cache.EraseTenantKey`
  deletes the wrapped DEK, so every entry for that scope becomes unreadable at once. Rows
  are then purged lazily.
- TTL per entry (default 24 h, max 7 d). Expired rows are never served.

## 6. Router

Score `c ∈ [0,1]` from prompt length, turn count, code blocks, and reasoning or planning cues. Tier
`small` < 0.35 ≤ `mid` < 0.7 ≤ `frontier`. A caller hint can only *raise* the floor if the
role allows it. Candidates are filtered by:

1. trust: `tainted` → only `injection_hardened`;
2. context window ≥ estimated tokens;
3. latency SLA (`p50_latency_ms ≤ sla`), relaxed only to the next tier, never past trust;
4. budget: if the worst case of the chosen tier exceeds the headroom, step down a tier; if
   nothing fits → `ErrBudgetExhausted` (402).

The output is an ordered list: the chosen tier first, then same-tier fallbacks, then the next
tier down. It feeds failover.

## 7. Failure modes

| Failure | Behaviour |
|---|---|
| Provider 5xx/timeout before first token | breaker records failure; next candidate |
| Provider fails mid-stream | stream ends with an error event; no retry (no duplicate output); budget reconciled on partial usage |
| Breaker open | candidate skipped; half-open probe after cool-down |
| All candidates fail | 502; reservation released |
| Postgres down | authz-independent but budget/audit fail → 503 (closed) |
| Embedder down | semantic lookup skipped (exact cache still works) |
| KEK missing at boot | process refuses to start |
| Halt (kill switch hook) | context cancelled, stream closed, `llm.halted` audited |
| Anthropic `stop_reason: refusal` | surfaced as `finish_reason: content_filter`; not cached |

## 8. STRIDE delta (new trust boundary TB9: gateway ⇄ model providers)

| Threat | Example | Control |
|---|---|---|
| S | Forged token / `alg:none` | OIDC verifier (M1); DAST case |
| S | Provider endpoint spoofing | Base URLs only from signed config; HTTPS required except loopback/cluster-local |
| T | Cache poisoning across tenants | HMAC partition + RLS + AEAD with partition AAD; tainted input never stored |
| T | Prompt injection via tool output | trust classification, hardened-only routing, no trusted-channel admission |
| R | Unattributed spend | `llm.invoke`/`llm.complete` hash-chained audit with actor and digest |
| I | Cross-tenant semantic hit | partition filter in SQL + RLS; DAST probe |
| I | PII in logs | `telemetry.Redact` on every log line and audit payload; prompts only as digests |
| D | Budget drain / large bodies | atomic budget reservation, 1 MiB body cap, `max_tokens` cap, server timeouts |
| D | Provider outage | breakers + failover + local models |
| E | Caller injects `system` instructions | rejected (400) until verified prompt references (M3) |

## 9. Acceptance tests

- Unit (`make test-unit`, ≥ 85%): adapters against `httptest` servers (SSE included), breaker
  states, failover-before-first-token, router tables, key derivation, envelope tamper,
  budget concurrency (N goroutines cannot overspend), redaction corpus (with Luhn negatives).
- RLS (`make test-rls`): cache/key/budget tables are invisible across tenant and env.
- Integration (`make test-int`): OIDC → OPA → budget → audit → fake provider → cache hit on
  the second call, all audited and verifiable with `surya audit verify`.
- DAST (`make sec-dast`): a Go attack harness against a running `surya-gw` with real
  Postgres: no or forged tokens, wrong audience, cross-tenant cache probe, `system`-role
  injection, oversized and malformed bodies, unknown fields, method and path fuzzing,
  security headers, no stack or PII leakage in errors.

## 10. Dependencies added

| Component | License | Why |
|---|---|---|
| pgvector 0.6 (Postgres extension) | PostgreSQL | semantic cache index |

No new Go modules. The OpenAI-compatible client, the Anthropic Messages client, the circuit
breaker and the vector literal are small in-house code.

The official Anthropic Go SDK (`anthropic-sdk-go/v2` v2.21.0, Apache-2.0) was evaluated first.
Its module graph adds `pgregory.net/rapid` (MPL-2.0, a test-only dependency of the SDK) and
AWS SDK modules whose license files carry unreviewed extra text, and the deny-by-default
license gate rejected all three (`make sec-license`: 3 of 116 SBOM components denied).
Weakening the gate for a provider adapter is not justified. The adapter therefore speaks the
documented Messages wire protocol (`anthropic-version: 2026-10-21`) directly. Switching to the SDK
later needs only one decision: a reviewed exception for test-only modules that are never linked.
