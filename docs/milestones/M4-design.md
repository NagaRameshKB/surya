# M4 design: dual kill switch, supervisory governor, full-flow sentinel, injection defense

Status: APPROVED 2026-12-12 (Ram, "Approve M4 as recommended"). Verification: `M4-cove-report.md`
Depends on: M1 (tenancy, authz, audit, secrets), M2 (llmgw), M3 (registries, HITL, mcpgw,
a2agw, orchestrator, sandbox), all approved 2026-12-12. Threats closed here: T1, R2, D1, D3,
E1, E2 (M0-design §4).

## 1. Scope

| In M4 | Deferred |
|---|---|
| **Kill switch**, two scopes. *Run*: one agent run. *Global*: the whole platform. A halt stops LLM streams, refuses new LLM/tool/A2A work, cancels the Temporal workflow, revokes the run's secret leases and deletes its sandboxes. The data-plane hot path is NATS only, with a < 100 ms propagation SLA | Console buttons (M6) |
| **Supervisory governor**: sliding windows over a shared telemetry stream. It detects trigger storms, tool loops, recursive or cyclic A2A delegation, rate floods and cost spikes, then throttles (deny) or suspends (run halt) | Learned baselines; M4 uses an EWMA |
| **Full-flow intent sentinel**: scores the whole run: goal, plan, every tool output, delegation chain and drafts. The score is cumulative and never goes down. Thresholds: *flag* forces HITL on every further tool call, reads included; *quarantine* halts the run | An ML classifier; M4 is detectors plus an optional LLM judge |
| **Prompt pinning**: the run pins the verified prompt SHA at start. Every later LLM call must load the same SHA, or the run aborts (T1) | Signing in the release pipeline (M5) |
| **Dual-LLM taint quarantine**: the privileged planner never sees untrusted content. Tool and peer output is passed through a quarantined extractor whose JSON output is schema-validated and size-bounded. Drafting runs as a quarantined call whose output is never parsed for actions | |
| **Tier-B guard** before every external action: (a) prompt pin, (b) sentinel, (c) governor, (d) registry risk + HITL (M3, in mcpgw), (e) budget/cache (M2, in llmgw) | |
| **Inbound delegation limits**: a2agw reads the chain from `dev.surya/delegation` (≤ 8 agent names), appends the authenticated peer, and the governor refuses depth > 3 and cycles; halted ⇒ 503 `HALTED`, throttled ⇒ 429 `THROTTLED` | **Outbound** A2A delegation (plan step `a2a/<peer>`): needs the per-environment peer registry that arrives with envmgr in M5. Streaming / push from peers |
| | Global-halt fan-out to every open Temporal workflow (`Effects.OpenRuns`) and sandbox deletion (`Effects.KillTask`): the hooks exist and are tested, but no Temporal list client or cluster client is wired until M5. Until then a global halt refuses all new work and cancels every bound context and stream; leases end on cancellation or within their 60–300 s TTL |

## 2. Kill switch

```
operator ─HTTPS(OIDC, acr=mfa)─▶ surya-agentgw /v1/halts ── authz killswitch.* ── audit
                                        │ Controller (holds Ed25519 halt key)
                                        ▼
                        NATS JetStream KV  surya_halt_runs   key run.<tenant>.<env>.<run> (TTL 7 d)
                                           surya_halt_global key state (history 16)
                                           surya_halt_lifts  pending lift requests (TTL 10 min)
                        NATS core          surya.halt.heartbeat (every 200 ms, signed)
                                        │ watch (push)
        ┌───────────────────────────────┼─────────────────────────────┐
        ▼                               ▼                             ▼
  killswitch.Switch in surya-gw   Switch in agentgw (mcpgw,      Enforcer (agentgw):
  (llmgw Halter + ctx cancel)     a2agw, activities)             Temporal cancel, lease
                                                                 revoke, sandbox delete
```

- **Switch** (every data-plane process) holds the halt state in memory. `Halted(ctx)` is a map
  lookup. `Bind(ctx, runID)` returns a context that is cancelled when the run or the platform
  is halted, so a stalled upstream stream stops too, not only at the next chunk.
- **Signed values.** Every KV value is `SignedHalt{payload, key_id, sig}` where
  `sig = Ed25519("surya.halt.v1\n" || sha256(payload))` (the M3 signing scheme). The payload
  carries scope, tenant, env, run, action, reason, issuer, `issued_at` and `seq`.
- **Fail closed (D3).** The global key must hold a validly signed `RESUMED` state, confirmed by
  two distinct operators (or the seq-1 `bootstrap` value, written only when the bucket has no
  history and the config says `bootstrap: true`), for work to run. Missing, deleted, unverifiable or replayed (older `seq`) ⇒ halted. Heartbeat silence > 1 s
  or a lost KV watch ⇒ halted until both recover. An unverifiable run value ⇒ that run halted.
- **Run halts are terminal**: never lifted. The KV bucket keeps them 7 days, longer than any run.
- **Issuing.** `run.halt` (tenant operator / tenant admin / platform operator; no MFA, since a
  run halt only stops work in the caller's own tenant and environment) and
  `killswitch.halt_global` (platform operator, MFA). The governor and sentinel halt runs through
  the platform path `SuspendRun` with a system actor. Halting is the safe direction, so it is
  never blocked: audit `killswitch.halt` is appended first. If the audit append fails, the halt is
  **still published** and the record is retried from an in-memory spool. The response says
  `audit: pending` (decision D1).
- **Lifting a global halt** needs two different platform operators with MFA. The first calls
  `POST /v1/halts/global/lifts` (signed request held in KV, 10 min TTL). The second calls
  `…/lifts/{id}/confirm`; Rego denies it when `requested_by` is the caller. Both are audited before the RESUMED value is written (R2, decision D2).
- **Enforcer** subscribes to the same KV. For a run halt it calls `Runs.Cancel` and
  `Broker.RevokeTask(run)` (mcpgw leases are now run-scoped: `task_id` = run id), and
  `sandbox.Kill(run)` once a cluster client is wired (M5). For a global halt it does the same for
  every run `OpenRuns` lists (M5, see §1). These effects use Postgres/Temporal/Kubernetes and are outside the
  100 ms SLA, which covers propagation: refusal of new work and cancellation of in-flight streams.

## 3. Governor

Every process publishes `TelemetryEvent` on `surya.telemetry.<tenant>.<env>` (invariant 2):
`run.start`, `tool.call`, `llm.call` (+cost), `a2a.delegate`. Every governor instance
subscribes to `surya.telemetry.>`, so all replicas hold the same windows. Admission is a local,
in-memory check. Limits come only from platform config (`governor:` block), never from tenant
data or agent output.

| Detector | Key | Default | Action |
|---|---|---|---|
| Trigger storm | tenant, env, agent | > 30 run starts / 60 s | throttle new runs 5 min |
| Tool loop | run, tool, args sha256 | ≥ 3 identical calls | suspend run |
| Run flood | run | > 20 tool calls / 60 s | suspend run |
| Delegation depth | chain | depth > 3 | refuse delegation |
| Delegation cycle | chain | agent already in chain | refuse + suspend run |
| Cost spike | tenant, env | 60 s spend > 5 × EWMA and > floor | throttle tenant-env LLM calls 5 min |

Suspend means a run halt with reason `governor:<detector>`, issued by the agentgw instance
that holds the controller. Governor unavailable (no telemetry subscription) ⇒ admission denies.

## 4. Sentinel and dual-LLM quarantine

**Flow** = goal (trust level), plan, each tool call (risk, args), each tool output (tainted),
delegation chain, drafts. `Assess(flow)` runs after the plan, after each tool output and
before the final answer:

- *Injection markers* in untrusted text, scanned on the concatenation of all untrusted
  segments so that a payload split across turns is seen whole: override phrases, role/turn
  tags, tool-call syntax, encoded blobs, hidden-text tricks.
- *Escalation*: risk rises read → write → destructive after untrusted content entered.
- *Goal drift*: a tool or peer outside the capability set the original goal was planned with.
- *Exfiltration*: a value that first appeared in untrusted output reappears in a later
  write or delegation argument.
- *Optional judge*: llmgw call with `Quarantined`, hardened tier and a fixed signed prompt
  (`surya-sentinel`). It returns JSON `{score, reasons}` that is schema-checked. Malformed
  output counts as 1.0.

Score = max(previous, detectors, judge) ∈ [0,1]. ≥ 0.5 **flag**: the orchestrator sends
`dev.surya/forceHitl` to mcpgw, which honours it only from `agent_runtime` and only to tighten:
every later call is gated, reads included.
≥ 0.8 **quarantine**: audit `sentinel.quarantine`, run halt, run ends `TASK_STATE_FAILED`
("quarantined"). Sentinel error ⇒ treated as flag: writes need HITL (M0 failure mode).

**Quarantine.** The planner runs before any tool output exists, and its input is checked
not to contain tainted text. Each tool or peer output goes through `quarantine.Extract`:
- If it is structured: validated against the registry's output schema.
- Otherwise: a quarantined LLM call returning `{summary ≤ 2000 chars, facts ≤ 20 × 300 chars}`.

The extract is what Draft/Answer/Revise see, as `role: tool` with `Quarantined: true`. Their
output is returned as data and never parsed for tool calls.

## 5. Contracts

- `contracts/proto/surya/v1/killswitch.proto`: `HaltScope`, `HaltAction`, `HaltPayload` (with
  `confirmed_by`, `env_kind`), `SignedHalt`, `Heartbeat`.
- `contracts/proto/surya/v1/governor.proto`: `TelemetryKind`, `TelemetryEvent`, `GovernorAction`,
  `GovernorVerdict`.
- `contracts/proto/surya/v1/sentinel.proto`: `SentinelAction`, `SentinelSignal`, `SentinelAssessment`.
- `run.proto`: `AgentRunInput.delegation` (`DelegationLink` chain), `AgentRunResult.sentinel_score`.
  The prompt pin is the SHA the Plan activity's gateway call reports; it travels in the workflow
  scope and every later call sends it as `llmgw.Call.PromptSHA256` (mismatch ⇒ refused).
- `agentgwconfig.v1.json` / `gatewayconfig.v1.json`: `nats`, `killswitch` (public keys; agentgw
  also the signing key id and env, `bootstrap`, `replicas`), `governor` limits, and in agentgw
  `sentinel` thresholds. MCP errors -32014 halted, -32015 throttled.
- No new Postgres tables: halt state is in NATS KV, so the hot path never touches Postgres.
  Sentinel assessments and governor verdicts go to the audit ledger.

## 6. Invariants and acceptance tests

| # | Invariant | Proof (command) |
|---|---|---|
| R10 | Run and global halt propagate < 100 ms (p99) to 20 processes with 2,000 bound contexts under telemetry load | `make bench-killswitch` (`test/bench`) |
| R10 | A halt stops an in-flight LLM call and tool call, refuses mcpgw/a2agw/llmgw work, cancels the workflow, revokes leases | `go test ./internal/killswitch ./internal/llmgw ./internal/mcpgw ./internal/a2agw -run 'Halt'`, `make test-int` `TestHaltRun` |
| D3 | Heartbeat loss, deleted / forged / replayed global value ⇒ halted | `go test ./internal/killswitch -run 'FailClosed|Heartbeat|Forged|Bootstrap'`, `make sec-dast` `TestHaltAbuse` |
| R2 | One operator cannot lift a global halt; lift needs two distinct MFA operators; every step audited | `make sec-dast` `TestHaltAbuse`, Rego tests |
| D1 | Trigger storm throttled; loop, cycle, depth and flood each suspend; tenants cannot change limits | `go test ./internal/governor` |
| E2 | Multi-turn split injection and gradual escalation are caught over the whole flow, but no single turn trips them; score never decreases | `go test ./internal/sentinel` |
| E1 | Planner never sees tainted text; extracts are schema-bound; draft output never becomes an action | `go test ./internal/orchestrator/...` |
| T1 | Prompt redeployed mid-run ⇒ run aborts | `go test ./internal/orchestrator -run PromptRedeployed`, `go test ./internal/llmgw -run PromptPin` |
| 6 | NATS, governor or sentinel down ⇒ deny or HITL, never open | unit + DAST |

## 7. STRIDE delta (TB12: data plane ⇄ NATS)

| Threat | Control |
|---|---|
| S forged halt / resume on NATS | Ed25519-signed values, keys from config; forged resume ⇒ stays halted |
| T replayed old RESUMED value | monotonic `seq` + `issued_at`; older ⇒ halted |
| R2 operator denies halt / lift | audited issuer + `acr`; dual control on lift |
| D3 NATS partition | heartbeat-loss fail-closed |
| D1 storm / loop / recursion | governor windows, depth, cycle |
| E1 / E2 injection, hijack | quarantine extractor, sentinel, forced HITL |
| D  attacker trips governor for another tenant | windows keyed by tenant + env; telemetry subjects carry env; only platform publishes |

## 8. Dependencies

| Module | License | Notes |
|---|---|---|
| `github.com/nats-io/nats.go` v1.56.0 | Apache-2.0 | M0 stack component; client + JetStream KV |
| `github.com/nats-io/nats-server/v2` v2.15.3 | Apache-2.0 | M0 stack component; embedded in tests and in single-node mode |
