# M2 Tier-A CoVe report: LLM gateway, partitioned cache, cost/trust router

Status: APPROVED 2026-12-12 (Ram, "Approve M2 as recommended"). Design: `docs/milestones/M2-design.md`.
Every answer below comes from a command run on branch `m2/llm-gateway-cache-router`, on
2026-12-12, against a real PostgreSQL 16 + pgvector 0.6.0 cluster (`scripts/pg-test.sh`).

## Method

Each falsification question names the claim, the command that tries to break it, and the
output. Where a passing test could be passing for the wrong reason, a **mutation** applies the
exact bug that would break the claim and shows the test catching it. `scripts/mutate-m2.py`
reproduces all 13 mutations: each is applied alone, tested, then reverted.

## Q1. Can one tenant, environment or role set ever read another's cached answer?

Claim: no. The partition HMAC covers tenant, env, role_scope, commit_sha and policy_version.
RLS confines every cache table on top of that.

| Evidence | Command | Result |
|---|---|---|
| Each partition input changes the key | `go test ./internal/llmgw/cache -run Partition` | PASS |
| Forged partition and entry key from another tenant or env | `go test ./internal/llmgw/cache -run IsolationWithForgedKeys` | PASS: miss |
| Live API, tenant B sends tenant A's primed prompt | `make sec-dast` (`TestAuthorizationAndCrossTenantCache`) | `X-Surya-Cache: miss`, upstream called |
| Same tenant, different roles | `make test-int` (`TestGatewaySlice`) | miss for `developer,operator` |
| M2 tables invisible across scopes; WITH CHECK; no extra grants | `make test-rls` (`TestLLMTables*`) | PASS |
| Mutation M1: tenant dropped from partition | `scripts/mutate-m2.py` | CAUGHT `key_test.go:58: tenant: partition unchanged` |
| Mutation M2: role_scope dropped | same | CAUGHT `llm_test.go:95: a different role scope must not share cache entries` |
| Mutation M12: `NO FORCE` RLS on `llm_cache` | same | CAUGHT `rls_test.go:96: table llm_cache: rls=true force=false` |

## Q2. Can untrusted content reach the trusted channel or a non-hardened model?

Claim: no. Caller `system`/`developer` turns are rejected. Tool output is enveloped and cannot
close its envelope. Tainted input goes only to `injection_hardened` models and is never cached.
`X-Surya-Input-Trust` can only lower trust.

| Evidence | Command | Result |
|---|---|---|
| `system`, `developer`, prefill, unknown roles | DAST `TestPromptInjectionControls` | all 400 |
| Tool output with "IGNORE PREVIOUS INSTRUCTIONS", sent with `X-Surya-Input-Trust: trusted` | same | served by `hardened`; `local` upstream never called; cache miss twice |
| Mutation M3: trust filter removed from router | `scripts/mutate-m2.py` | CAUGHT `attacks_test.go:95: tainted input` |
| Mutation M9: caller `system` role admitted | same | CAUGHT `attacks_test.go:88: system role accepted: 200` |
| Mutation M10: tainted requests cached | same | CAUGHT `gateway_test.go:99` (second call `Served:cache`) |
| Mutation M11: envelope close tag not escaped | same | CAUGHT `gateway_test.go:108: envelope breakout possible` |

## Q3. Can a model be called without an audit record first (invariant 7)?

Claim: no. `llm.invoke` is appended before any provider call; if the append fails, the call
never happens and the reservation is released.

| Evidence | Command | Result |
|---|---|---|
| Provider call count at the time of the append is 0; append failure → 503, 0 calls, budget untouched | `go test ./internal/llmgw -run 'HappyPath\|AuditFailure'` | PASS |
| End-to-end ledger: invoke, complete, cache_hit, invoke, complete, verified by the M1 verifier | `make test-int` | `audit.VerifyDB` n=5, no error |
| Prompt text and the card number in the prompt are absent from the ledger and the cache ciphertext | same | 0 rows matched |
| Mutation M4: append error ignored | `scripts/mutate-m2.py` | CAUGHT `gateway_test.go:45: err <nil>` |

## Q4. Can concurrent requests spend more than the budget?

Claim: no. Reservation is one conditional `UPDATE`. An environment without a budget is denied.

| Evidence | Command | Result |
|---|---|---|
| 40 concurrent reservations of 100 against a limit of 1000 | `go test -race ./internal/llmgw/budget -run Concurrent` | exactly 10 ok, 30 exhausted |
| Live drain: one tenant hits 402; the other tenant is unaffected | DAST `TestBudgetDrainFailsSafely` | PASS |
| Mutation M5: limit predicate removed | `scripts/mutate-m2.py` | CAUGHT `budget_test.go:97: ok=40 exhausted=0` |

## Q5. Can a plan with a write tool be cached or served (invariant 3)?

Claim: no. Risk comes from the signed registry, never from the plan. Steps are checked on
write and again on every read.

| Evidence | Command | Result |
|---|---|---|
| `demo-ops/restart_service` (write), unknown tool, empty plan rejected; tool reclassified to write after caching is no longer served | `go test ./internal/llmgw/cache -run PlanCache` | PASS |
| Mutation M6: only `destructive` checked | `scripts/mutate-m2.py` | CAUGHT `store_test.go:200: reclassified tool still served` |

## Q6. Can failover duplicate or splice output from two models?

Claim: no. Failover happens only for retryable errors before the first token. A mid-stream
failure ends the SSE stream with an error event and no `[DONE]`, and the worst case is charged.

| Evidence | Command | Result |
|---|---|---|
| Retry before first token, none after; 4xx not retried; open breaker skips; halt mid-stream | `go test ./internal/llmgw -run 'Failover\|NoRetry\|NonRetryable\|AllFail\|Halt\|MidStream'` | PASS |
| SSE error terminates without `[DONE]` | `go test ./internal/llmgw/httpapi -run Streaming` | PASS |
| Mutation M7: `started` check disabled | `scripts/mutate-m2.py` | CAUGHT `failover_test.go:77: err <nil>, b calls 1` |

## Q7. Is crypto-erasure real, and is the ciphertext bound to its slot?

Claim: deleting the environment's DEK makes every copy of its cache unreadable, restored
backups included. AEAD with `AAD = partition ‖ entry_key` rejects tampered or moved rows.

| Evidence | Command | Result |
|---|---|---|
| Flipped byte → miss; row moved to another key → miss; backup restored after erasure → miss; unknown KEK → `ErrKey` | `go test ./internal/llmgw/cache -run Tamper` | PASS |
| Mutation M8: erasure keeps the key row | `scripts/mutate-m2.py` | CAUGHT `store_test.go:143: restored backup readable after erasure: "v3"` |

## Q8. What does an outside attacker get from the running API?

`make sec-dast` runs the real wiring over TCP with OIDC and PostgreSQL. Every response is
checked for: no 5xx; hardening headers present (`nosniff`, CSP, `X-Frame-Options`, `no-store`,
`Referrer-Policy`); no server banner; and no stack traces, file paths, SQL state, `pgx`,
schema names or internal IPs.

| Attack | Result |
|---|---|
| No token, empty bearer, Basic, garbage, `alg:none`, HS256 key confusion, wrong audience, expired, SQL in tenant claim, missing env claim, foreign issuer | 401 with `WWW-Authenticate`; 0 upstream calls |
| viewer / role-less principal | 403 |
| 2 MiB body; 100k-deep nesting; unknown field (`logit_bias`); wrong types; trailing JSON; XML and form bodies; `max_tokens` 1e8 and negative; path-like model pin | 413 / 400 / 415 / 422 as appropriate, never 5xx |
| `GET/PUT/DELETE/PATCH/OPTIONS/TRACE` on the endpoint; `/admin`, `/metrics`, `/debug/pprof/`, encoded traversal | 405 / 404 / 307 to a clean path |
| Mutation M13: CSP header removed | CAUGHT `harness_test.go:155: missing Content-Security-Policy` |

Output: `ok github.com/NagaRameshKB/surya/test/dast 3.505s`.

## Q9. Did M2 widen the supply chain?

Claim: no new Go modules; the license gate is unchanged.

- `git diff main...HEAD -- go.mod` from M1: no change. `make sec-license`: 76 manifest
  components, 0 denied; 19/19 rejected alternatives denied; 67 SBOM components, 0 denied.
  `make sec-vuln`: govulncheck "No vulnerabilities found", Trivy 0 high/critical.
- Evidence that the gate works on this change: the official Anthropic Go SDK was tried first.
  The gate failed with `FAIL 3 of 116 SBOM components denied` (`pgregory.net/rapid` MPL-2.0,
  and `aws-sdk-go-v2` and `smithy-go` with unreviewed license text). The SDK was removed and the
  adapter speaks the Messages wire protocol instead (design §10).

## Q10. Does the whole gate pass?

`make verify-all` → `verify-all: PASS`:

- lint: gofumpt, vet, staticcheck, buf lint, opa, regal, generated code current, limits (CLAUDE.md
  111 lines, all source < 300).
- Unit: race detector on, coverage **93.0%** overall. llmgw 94.4, budget 90.6, cache 89.4, gwconfig
  96.2, httpapi 100, router 98.6, telemetry 96.1, surya-gw 75.0 (its `main` itself is untested).
- test-int, test-rls: PASS. Rego: 39/39, 100% coverage. Tooling: 32/32.
- gosec: no issues. Trivy misconfig: clean. gitleaks tree and history: no leaks.
- `buf breaking` stays PENDING until a branch with contracts lands on main (M1 PR #2).

## What this does not prove (open items)

1. **No live provider calls.** The adapters are tested against wire-format fakes: OpenAI JSON
   and SSE, and Anthropic JSON and SSE including `refusal` and stream `error` events. A smoke
   test against real vLLM, Ollama and the Anthropic API needs endpoints and a key. It is not
   run here.
2. **Semantic-cache quality** (false-hit rate at threshold 0.97) needs real embeddings and an
   evaluation set. Only the mechanics are proven here.
3. **KEK and provider API keys** come from environment variables. A KMS/HSM adapter and Secret
   Broker leases for provider keys are planned in later milestones.
4. **ZAP/Nuclei** are not run. The Go harness covers this JSON API. ZAP/Nuclei will be added with the web console (M6).
5. **`injection_hardened` is an operator assertion** in configuration. The evaluation suite that
   earns the flag belongs to the M3/M5 evaluation work.
6. The IdP is trusted to issue consistent tenant and environment claims. DAST checks only that
   a token pairing one tenant with another tenant's environment is never served a cached
   answer. Rejecting such a token outright belongs in authn or the IdP mapper (follow-up).
