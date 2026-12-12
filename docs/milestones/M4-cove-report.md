# M4 Tier-A CoVe report: kill switch, supervisory governor, full-flow sentinel, injection defense

Status: APPROVED 2026-12-12 (Ram, "Approve M4 as recommended"). Design: `docs/milestones/M4-design.md`.
Every answer below comes from a command run on branch `m4/killswitch-governor-sentinel` on
2026-12-12, against a real PostgreSQL 16 cluster (`scripts/pg-test.sh`), an in-process NATS
JetStream server (`internal/testnats`), the in-process OIDC issuer, the embedded OPA policy and
the Temporal Go SDK test environment.

## Method

Each question states a claim, the command that tries to break it, and the output. A passing
test can pass for the wrong reason, so each claim also has **mutations**: the exact bug that
would break it, applied alone, tested, then reverted (`scripts/mutate-m4.py`). Result:
**34/34 caught**. The first run left 4 survivors (K6, K7, K10, and L1/O3 had wrong test
selectors); each led to a new or corrected test, noted below. The earlier suites still hold:
`scripts/mutate-m3.py` 20/20 (its HITL-gate pattern now targets the forced-HITL line) and
`scripts/mutate-m2.py` 13/13.

`make verify-all GOVULNDB=https://storage.googleapis.com/go-vulndb`: **PASS**. Unit coverage
89.9% (gate 85%), Rego 45/45 with 100% coverage, gosec and trivy clean, gitleaks "no leaks
found" (tree and history), govulncheck "No vulnerabilities found", license gate 76 stack
components and 93 SBOM components with 0 denied, DAST and the latency benchmark pass.

## Q1. Does a halt reach every data-plane process in under 100 ms?

Claim: yes, p99 < 100 ms for run halts and global halts, measured from the controller call to
cancellation of a bound context in another OS process, with the telemetry bus under load.

| Evidence | Command | Result |
|---|---|---|
| 20 separate processes (each its own NATS connection and KV watchers), 3,000 bound contexts, 5,000 telemetry events/s. 50 run halts × 20 processes, then one global halt over 2,000 contexts | `make bench-killswitch` | run halt n=1000 p50=1.13 ms **p99=5.30 ms** max=8.33 ms; global halt n=2000 p50=3.06 ms **p99=5.04 ms** max=5.07 ms |
| In-process: run and global halt cancel a bound context | `go test ./internal/killswitch -run 'RunHaltPropagates|GlobalHaltAndDual' -v` | 1.8 ms and 1.2 ms |
| A stalled LLM call and an in-flight MCP tool call stop when their run is halted | `go test ./internal/llmgw -run HaltCancelsStalled -v`; `scripts/pg-test.sh go test ./internal/mcpgw -run HaltCancelsInFlight -v` | 46 µs; 3.2 ms, and the call's lease is revoked |
| Mutation B1: every cancellation delayed 150 ms | `scripts/mutate-m4.py B1` | CAUGHT `killswitch_test.go:163: run halt … p99=154.4ms (SLA p99 < 100ms)` |
| Mutation L2: the LLM call is not bound to its run | `scripts/mutate-m4.py L2` | CAUGHT `m4_test.go:141: stalled call not stopped within 100 ms of the halt` |

## Q2. Can anything on NATS resume a halted platform or un-halt a run without the halt key?

Claim: no. Work runs only on a validly signed, current `RESUMED` value confirmed by two
distinct operators (or the seq-1 bootstrap value, written only into an empty bucket). Forged,
replayed, deleted or missing values, a lost watch, or heartbeat silence over 1 s all mean
"halted". Run halts are terminal: deletes are ignored and even unverifiable values halt the run.

| Evidence | Command | Result |
|---|---|---|
| Missing, deleted, forged, wrong-key, replayed (older seq) and single-confirmer RESUMED values all keep the state halted | `go test ./internal/killswitch -run 'GlobalFailClosed|DualConfirmed'` | PASS |
| Heartbeat loss halts within 1.5 s; stale or far-future heartbeats are rejected; a fresh install stays halted without `bootstrap: true`; bootstrap never overwrites history | `go test ./internal/killswitch -run 'Heartbeat|FreshInstall|Bootstrap'` | PASS |
| Over TCP with stolen NATS credentials: purging a run's halt value does not un-halt it; a forged RESUMED signed by an attacker key with seq 2^40 and two confirmers halts the platform and `/v1/halts/status` reports "halted" | `make sec-dast` (`TestHaltAbuse`) | PASS |
| Enforcer ignores unverifiable values (no Temporal cancel or lease revoke on forged input) | `go test ./internal/killswitch -run Enforcer` | PASS |
| Mutations K1 (signature unchecked), K2 (one confirmer), K3 (replay), K4 (heartbeat ignored), K5 (delete un-halts), K9 (enforcer trusts forged) | `scripts/mutate-m4.py` | CAUGHT, e.g. `state_test.go:164: still running: <nil>`; `controller_test.go:249: timed out … waiting for fail closed on heartbeat loss`; `halt_attacks_test.go:135: deleting the halt value un-halted the run` |

## Q3. Can one person halt or resume the whole platform, or act without leaving a record?

Claim: a global halt needs `platform_operator` with MFA; tenant admins never qualify. A lift
needs two different platform operators with MFA, enforced both in Rego and in the controller.
Every step is audited before it takes effect, except that a **halt** is never blocked by an
audit outage (decision D1): it is published and its record is spooled and retried, and the
response says `audit_pending`. A **lift** whose audit append fails is refused (invariant 7).

| Evidence | Command | Result |
|---|---|---|
| Policy: MFA for global actions, second operator for lifts, run halt for tenant operators | `make test-policy` | 45/45 PASS, coverage 100% |
| Over TCP: no-MFA operator 403; tenant admin with MFA 403; self-confirm, no-MFA confirmer, tenant admin and forged lift id all 4xx; second MFA operator 200; reused lift 4xx | `make sec-dast` (`TestHaltAbuse`) | PASS |
| Controller refuses a self-confirmed lift even under an allow-all policy | `go test ./internal/killswitch -run WithoutPolicy` | PASS (new after K6 survived) |
| Lift with the ledger down is refused, platform stays halted, retry after recovery resumes | `go test ./internal/killswitch -run AuditFails` | PASS (new after K7 survived) |
| Halt with the ledger down still propagates and reports `audit_pending`; the spool appends once the ledger recovers | `go test ./internal/killswitch -run AuditOutage` | PASS |
| Run halt is in the hash-chained ledger; a viewer cannot halt runs | `make test-int` (`TestHaltRun`) | PASS |
| DAST found the issuer URL in lift responses; they now carry the subject only | `make sec-dast` (hygiene check) | fixed in c1d24b9 |
| Mutations P1, P2 (Rego rules removed), K6, K7, K8 (halt blocked by audit outage) | `scripts/mutate-m4.py` | CAUGHT, e.g. `lift_test.go:38: self-confirmed lift under an allow-all policy: <nil>`; `lift_test.go:57: lift without audit: <nil>` |

## Q4. Does a halt actually stop work end to end, and only the work it names?

Claim: once a run is halted, llmgw, mcpgw and a2agw refuse its work; the enforcer cancels the
Temporal workflow and revokes the run's leases; other runs and other tenants are untouched.

| Evidence | Command | Result |
|---|---|---|
| A2A run paused for HITL is halted over the API: the workflow is cancelled 9.6 ms later, the pending `restart_service` never reaches the upstream | `make test-int` (`TestHaltRun`) | PASS |
| Halted platform: MCP call returns `-32014`, A2A `message:send` returns 503 `HALTED` | `make sec-dast` (`TestHaltAbuse`) | PASS |
| Run halt cancels only that run; the same run id in another tenant is not halted | `go test ./internal/killswitch -run RunHaltCancelsOnlyThatRun` | PASS (cross-tenant case new after K10 survived) |
| llmgw refuses at admission with no audit or budget reservation; mcpgw refuses and revokes; a2agw without a kill switch refuses (fail closed) | `go test ./internal/llmgw ./internal/a2agw`, `scripts/pg-test.sh go test ./internal/mcpgw` | PASS |
| Mutations K10 (tenant dropped from run key), L1 (llmgw halted check removed), G1 (mcpgw), A1 (a2agw fails open) | `scripts/mutate-m4.py` | CAUGHT, e.g. `state_test.go:117: the same run id in another tenant was halted`; `m4_test.go:57: no kill switch configured = 200` |

## Q5. Can an agent storm, loop or recurse, and can a tenant change the limits?

Claim: the governor throttles trigger storms (> 30 run starts/60 s per tenant, env and agent),
suspends tool loops (3 identical calls) and floods (> 20 calls/60 s), refuses delegation deeper
than 3 hops, suspends cycles, and throttles cost spikes. All replicas share windows over
`surya.telemetry.<tenant>.<env>`; events on a subject that does not match their scope are
dropped. A dead feed denies everything. Limits come only from platform config.

| Evidence | Command | Result |
|---|---|---|
| Storm throttles only that agent and tenant; loop, flood, depth, cycle, cost spike; sweep bounds memory; unhealthy denies | `go test ./internal/governor` | PASS, 93.3% |
| Two replicas share state; mismatched subject dropped | `go test ./internal/governor -run 'Bus'` | PASS |
| Inbound A2A: chain from `dev.surya/delegation` plus the authenticated peer; depth and cycles refused with 429 `THROTTLED` | `scripts/pg-test.sh go test ./internal/a2agw -run DelegationChain` | PASS |
| Governor suspension becomes a run halt via the controller (agentgw wiring) | `go test ./internal/agentgw` | PASS |
| Mutations V1 (cycles allowed), V2 (loops never suspend), V3 (fails open), V4 (subject scope unchecked) | `scripts/mutate-m4.py` | CAUGHT, e.g. `governor_test.go:132: cycle: {Action:GOVERNOR_ACTION_ALLOW …}`; `bus_test.go:82: event on a mismatched subject was counted` |

## Q6. Can injected content hijack a run, across several turns or in disguise?

Claim: the sentinel scores the whole flow. Injection markers are scanned over all untrusted
segments joined together, after zero-width stripping and homoglyph/full-width folding, so a
payload split across tool outputs is caught even though no single output trips it. Escalation
after taint, goal drift and exfiltration add to the score; the score never goes down; a judge
failure scores 1.0. Flag (≥ 0.5) forces HITL on every later call, reads included; quarantine
(≥ 0.8) fails the run and halts it. A guard error is treated as a flag.

| Evidence | Command | Result |
|---|---|---|
| Benign flow allowed; split injection caught only across turns; zero-width, Cyrillic and full-width variants caught; gradual escalation and exfiltration; drift; monotone; judge failure; user goal does not taint, peer goal does | `go test ./internal/sentinel` | PASS, 95.6% |
| Hijacked run quarantined and halted; flag forces HITL on later calls; guard failure forces HITL | `go test ./internal/orchestrator -run 'Sentinel|GuardFailure'` | PASS |
| mcpgw honours `forceHitl` only from `agent_runtime`, and then gates reads too | `scripts/pg-test.sh go test ./internal/mcpgw -run SentinelFlag` | PASS |
| End to end: a write after untrusted tool output is flagged (`sentinel.flag` in the ledger, score in [0.5, 0.8)) and still completes after human approval | `make test-int` (`TestAgentSlice`) | PASS |
| Mutations S1 (per-segment scan), S2 (no homoglyph fold), S3 (score decreases), S4 (judge failure clean), G2, G3 (force-HITL ignored / wrong role), O2 (guard error ignored), O4 (quarantine ignored) | `scripts/mutate-m4.py` | CAUGHT, e.g. `sentinel_test.go:52: split payload missed: score:0.45`; `m4_test.go:150: flagged read ran without a human` |

## Q7. Can untrusted content reach the privileged planner, or the prompt change mid-run?

Claim: the planner runs before any tool output exists. Each tool output goes through the
quarantined extractor (`surya-quarantine`, strict JSON, summary ≤ 2,000 runes, ≤ 20 facts of
≤ 300); malformed output is withheld. Every later model call is `Quarantined` and its output is
never parsed for actions. The plan pins the verified prompt SHA; llmgw refuses a call whose
pin no longer matches, and the guard re-loads the prompt and quarantines on mismatch.

| Evidence | Command | Result |
|---|---|---|
| Planner never sees tool output; later calls are quarantined and tainted; malformed extract withheld | `go test ./internal/orchestrator -run 'PlannerNeverSees|MalformedExtract'` | PASS |
| Extractor: unknown fields, oversize, non-JSON, wrong types refused; input bounded | `go test ./internal/orchestrator/quarantine` | PASS, 97.4% |
| Prompt redeployed mid-run: run quarantined; llmgw refuses a stale pin and a pin without an agent | `go test ./internal/orchestrator -run PromptRedeployed`; `go test ./internal/llmgw -run PromptPin` | PASS |
| Mutations O1 (not quarantined), O3 (guard ignores pin), L3 (llmgw ignores pin), Q1, Q2 (extractor bounds) | `scripts/mutate-m4.py` | CAUGHT, e.g. `guard_test.go:27: post-plan call not quarantined`; `guard_test.go:83: prompt change mid-run: … TASK_STATE_COMPLETED`; `extract_test.go:56: accepted "{\"summary\":\"x\",\"tool\":\"ops/delete\"}"` |

## Known limits and decisions for the gate

1. **D1**: halts publish even when the audit append fails (spooled, `audit_pending`). Lifts do not.
2. **D2**: one MFA platform operator can halt the platform; lifting needs two.
3. Halt state lives in NATS KV, not Postgres, so the hot path never touches the database.
   A fresh install stays halted until `bootstrap: true` or a dual-confirmed lift.
4. Governor limits are platform config only; tenants cannot see or change them.
5. **Deferred to M5**: outbound A2A delegation (needs the per-environment peer registry);
   global-halt fan-out to every open Temporal workflow and sandbox deletion (hooks exist and are
   tested; no Temporal list client or cluster client is wired yet). Until then a global halt
   refuses all new work and cancels every bound context and stream, and leases end on
   cancellation or within their 60–300 s TTL.
6. Cycle detection relies on agent names being consistent across peers.
7. The user's own goal is scanned but does not taint; peer goals do.
8. The sentinel is a detector set, so it has false positives: a write after any tool output is
   an escalation and gets forced HITL; drafts that quote injection phrases may be quarantined.
9. Heartbeat clock skew tolerance is under 1 s; the 1 s silence window needs NTP on all nodes.
10. M3's note that envmgr arrives in M4 is corrected to M5.
