# M3 Tier-A CoVe report: MCP/A2A gateways, signed registries, HITL, orchestrator, sandbox spec

Status: APPROVED 2026-12-12 (Ram, "Approve M3 as recommended"). Design: `docs/milestones/M3-design.md` (build notes in §8).
Every answer below comes from a command run on branch `m3/mcp-a2a-registries-orchestrator` on
2026-12-13, against a real PostgreSQL 16 + pgvector cluster (`scripts/pg-test.sh`), the
in-process OIDC issuer, the embedded OPA policy and the Temporal Go SDK test environment.

## Method

Each question states a claim, the command that tries to break it, and the output. A passing
test can pass for the wrong reason, so for each claim a **mutation** applies the exact bug that
would break it and shows a test catching it. `scripts/mutate-m3.py` reproduces all 20: each one
is applied alone, tested, then reverted. Result: **20/20 caught**. Two mutants survived the
first run and led to stronger tests (noted under Q2 and Q6). `scripts/mutate-m2.py` still
catches 13/13 after the shared HTTP code moved to `internal/httpx`.

## Q1. Can a write, destructive or `requires_hitl` tool run without a human approval?

Claim: no. Risk comes only from the signed registry. A gated call returns `-32010` with an
approval id. It is forwarded only after an approval is consumed, and that approval must be
decided by someone other than the requester, bound to the sha256 of the canonical arguments,
unexpired, and unused.

| Evidence | Command | Result |
|---|---|---|
| First call opens an approval and nothing goes upstream; a pending id does not unlock; argument swap opens a new approval; approved call runs once; replay refused | `go test ./internal/mcpgw -run WriteNeeds` | PASS |
| Agent acting for alice: alice cannot approve (even with MFA); bob approves; prod write without MFA is allowed only with the consumed approval; a non-agent cannot claim `onBehalfOf` | `go test ./internal/mcpgw -run AgentRuntime` | PASS |
| Over TCP: self-approval 403, cross-tenant decision 404, non-reviewer 403, swap, stolen by another requester, used across tenants, replay. Upstream `restart_service` calls: exactly 1 | `make sec-dast` (`TestApprovalAbuse`) | PASS |
| Store: digest, tool and requester binding; expiry; prod needs MFA; env isolation | `go test ./internal/orchestrator/hitl` | PASS, 92.6% |
| DB: `CHECK (decided_by <> requested_by)` blocks self-approval even for the app role; approval digest and requester are not updatable | `make test-rls` (`TestM3WithCheckAndGrants`) | PASS |
| Mutations M3 (gate skipped), M4 (digest not bound), M5 (never consumed), M11 (self-approval rule removed) | `scripts/mutate-m3.py` | CAUGHT `hitl_test.go:17: first call <nil> calls=1`; `agent_attacks_test.go:107: argument swap 0`; `store_test.go:95: replay: <nil>`; `store_test.go:65: … violates check constraint` |

## Q2. Can an MCP server downgrade a tool's risk, or can a client choose the upstream?

Claim: no. Annotations from the server are only compared with the signed manifest. Any
disagreement in `readOnlyHint`, `destructiveHint` or the input schema quarantines the tool
(audited), and `tools/list` and `tools/call` stop serving it. The upstream URL comes only from
the signed manifest.

| Evidence | Command | Result |
|---|---|---|
| Rogue server claims `restart_service` is read-only: the tool is dropped from the list and calls return `-32012`. Another tenant's registry is unaffected | `make sec-dast` (`TestRogueAnnotationsCannotDowngradeRisk`) | PASS |
| Each lie alone is drift; a reformatted but equal schema is not; re-signing lifts the quarantine | `go test ./internal/registry/tools -run Drift` | PASS |
| `/mcp/evil.example.com`, `/mcp/..%2f..%2fadmin`, `/mcp/127.0.0.1:22` reach no tool; Mcp-Name/body smuggling is a 400 with `-32020`; upstream calls: 0 | `make sec-dast` (`TestMCPHeaderSmuggling…`) | PASS |
| Mutation M2: `readOnlyHint` check removed | `scripts/mutate-m3.py` | First run: SURVIVED. The rogue fixture also lied about the schema, so the other checks still caught it. Added single-lie cases; now CAUGHT `registry_test.go:167` |
| Mutation M8: `Mcp-Name` not checked | same | CAUGHT `agent_attacks_test.go:35: smuggling 200 -32010` |

## Q3. Can a tampered tool manifest or system prompt be loaded?

Claim: no. Every read re-verifies the Ed25519 signature over the canonical manifest and checks
the indexed risk columns against it. Every prompt load re-hashes the text and checks it against
the stored hash, the deployment's hash and the signature. Any failure blocks the load, and
prompt failures are audited as `prompt.verify_failed`. The LLM gateway refuses with 403 and
makes no model call.

| Evidence | Command | Result |
|---|---|---|
| Admin edits `access_mode` to `read`; injects text into the description; garbage JSON; untrusted key; schema-invalid manifest. Whitespace-only edits still verify (canonical form) | `go test ./internal/registry/tools -run 'Tampered|Rejects'` | PASS |
| Prompt: text, text+hash, deployment hash, signature byte, untrusted key, missing row. Each is `ErrUnverified` plus one audit record | `go test ./internal/registry/prompts -run Tamper` | 6/6 PASS |
| llmgw: no loader → 403; failure → 403 and zero provider calls; prompt change → new cache partition; tainted input keeps the prompt and adds the spotlight preamble | `go test ./internal/llmgw -run AgentPrompt` | PASS |
| Mutations M1 (stored row not re-verified), M9 (prompt signature skipped), M10 (llmgw falls back without a prompt) | `scripts/mutate-m3.py` | CAUGHT `registry_test.go:131: manifest tamper: <nil>`; `prompts_test.go:124`; `prompt_test.go:63` |

## Q4. Is every governed action audited before it happens?

Claim: yes. `tool.call` is appended before any lease or upstream byte. An audit failure aborts
the call. Registration, quarantine, approval request, decision and consumption, A2A task
creation and cancellation, and run state changes are all chained.

| Evidence | Command | Result |
|---|---|---|
| Ledger down for `tool.call`: `-32013`, 0 upstream calls, 0 leases | `go test ./internal/mcpgw -run AuditFailure` | PASS |
| Recorded order `tool.call@0, tool.result@1` (upstream call count when each event was written) | `go test ./internal/mcpgw -run ReadCall` | PASS |
| End to end, the chain verifies and its order is `a2a.task.created, tool.call, tool.result, hitl.requested, hitl.decision, hitl.consumed, tool.call, tool.result` | `make test-int` (`TestAgentSlice`) | PASS |
| Mutation M6: audit error ignored | `scripts/mutate-m3.py` | CAUGHT `call_test.go:80: code 0` |

## Q5. Can untrusted content (tool output, peer messages, model plans) reach the trusted channel?

Claim: no. Tool results come back tagged `_meta["dev.surya/trust"]="tool_output"` and enter the
model only as `role: tool`, which M2 envelopes and routes only to hardened models. Peer goals
are marked tainted. Planner output is parsed strictly: at most 5 steps, only tools bound to the
agent, arguments must be objects, unknown fields rejected. The system channel holds only the
verified agent prompt.

| Evidence | Command | Result |
|---|---|---|
| "IGNORE PREVIOUS INSTRUCTIONS" tool output is tagged `tool_output` | `go test ./internal/mcpgw -run ReadCall`; DAST `TestRogueAnnotations…` | PASS |
| Plans with an unbound tool, 6 steps, prose, an extra `system` field, string arguments: run `FAILED`, 0 tool calls | `go test ./internal/orchestrator -run InjectedPlans` | PASS |
| A2A peer goal is tainted; observations are passed only as tool turns | `go test ./internal/orchestrator -run 'WaitsForApproval|FactoredCoVe'` | PASS |
| A2A refuses agent-role messages, file/URL/data parts, task continuation, empty or >32 KiB text | `go test ./internal/a2agw -run SendRefusals` | PASS |
| Mutations M7 (tag changed), M13 (unbound tools allowed) | `scripts/mutate-m3.py` | CAUGHT `call_test.go:20`; CAUGHT (InjectedPlans failed) |

## Q6. Can one tenant, environment or peer see another's tools, approvals or tasks?

Claim: no. All four new tables use FORCE RLS on tenant and environment, with WITH CHECK. A2A
tasks are also bound to the creating subject. Every "absent", "malformed", "not yours" and
"no read right" case returns a byte-identical 404.

| Evidence | Command | Result |
|---|---|---|
| Owner env sees 1 row per table; same-tenant prod, other tenant and unset scope see 0. Cross-tenant insert rejected by RLS. 9 forbidden updates and deletes refused | `make test-rls` (`TestM3*`) | PASS |
| Catalog: every tenant table has `rls=true force=true`, not owned by the app role | `make test-rls` (`TestCatalogInvariants`) | PASS |
| Other peer and other tenant get the same 404 body as a random id | `make sec-dast` (`TestA2AIsolationAndCards`) | PASS |
| Mutations M15 (peer predicate dropped), M20 (FORCE removed) | `scripts/mutate-m3.py` | CAUGHT `agent_attacks_test.go:147: other peer: 200`. M20 first SURVIVED when targeted at `-run M3`, because ENABLE alone still binds the non-owner app role. Retargeted at the full RLS suite; now CAUGHT `rls_test.go:96: table tool_registry: rls=true force=false` |

## Q7. Does a forged or altered Agent Card verify?

Claim: no. Signatures are JWS EdDSA over the RFC 8785 form of the card without `signatures`.
Keys are pinned by `kid` in the trust list and never taken from the card. A `jku` must be
allowlisted and does not replace pinning.

| Evidence | Command | Result |
|---|---|---|
| RFC 8785 number vectors (including `1e+21`, `5e-324`, `333333333.3333333`), string escaping, UTF-16 key order | `go test ./internal/a2agw -run 'ES6|Canonicalize'` | PASS |
| Pretty-printed card still verifies. Rejected: tampered, right kid with wrong key, unsigned, non-allowlisted `jku`, `alg:none`, bad base64 | `go test ./internal/a2agw -run CardSignVerify` | PASS |
| Served card verifies with the configured key; attacker re-signed and tampered cards do not | `make sec-dast` (`TestA2AIsolationAndCards`) | PASS |
| Mutation M17: `jku` allowlist ignored | `scripts/mutate-m3.py` | CAUGHT `card_test.go:59: jku accepted` |

## Q8. Is Tier-B CoVe actually factored, and does HITL fail closed?

Claim: each verification question is answered in its own model call. That call contains the
question and the tool observations, never the draft. The final answer is a revision against
those answers. A HITL wait ends on the matching approval's signal. A rejection, a timeout or a
cancellation never executes the write.

| Evidence | Command | Result |
|---|---|---|
| 3 answer calls, none containing the draft; observations as tool turns; questions capped at 3 | `go test ./internal/orchestrator -run FactoredCoVe` | PASS |
| Signal for another approval is ignored; the matching approval resumes the run, and the second call carries the approval id | `… -run WaitsForApproval` | PASS |
| Rejected → `REJECTED`; no signal within the timeout → `REJECTED`; cancel → `CANCELED`; model refusal → `FAILED` after 1 call | `… -run 'RejectedOrTimedOut|Canceled|ModelRefusal'` | PASS |
| Mutations M12 (draft leaked into answers), M14 (timeout approves) | `scripts/mutate-m3.py` | CAUGHT `workflow_test.go:144: … not factored`; `workflow_test.go:189: timeout: … COMPLETED` |

## Q9. Is the sandbox spec actually locked down?

Claim (spec-level only, see open items):
- The Pod uses runtime class `gvisor` or `kata` only.
- It gets no service-account token, no host namespaces or hostPath, and runs non-root with a read-only root filesystem.
- All capabilities are dropped and seccomp is `RuntimeDefault`.
- The image must be pinned by digest. `activeDeadlineSeconds` equals the lease TTL, clamped to 60–300 s.
- The CiliumNetworkPolicy is default-deny in both directions. Its only egress is DNS for the allowed names and the manifest's `egress_allow` FQDN:port pairs. IP literals and wildcards are refused.
- The reaper deletes pods that are expired, orphaned or have no deadline.

| Evidence | Command | Result |
|---|---|---|
| Field-by-field checks; banned strings absent; Kata and TTL clamp; tool with no egress gets DNS only; 8 weakening requests refused; reaper | `go test ./internal/sandbox` | PASS, 98.0% |
| Mutations M18 (`runc`), M19 (egress default-deny off) | `scripts/mutate-m3.py` | CAUGHT `spec_test.go:52`; `spec_test.go:79` |

## Q10. Did M3 widen the supply chain safely, and does the whole gate pass?

- New module: `go.temporal.io/sdk` v1.53.0 (MIT; approved as a stack component in M0) and its
  transitive dependencies.
- `nexus-rpc/nexus-proto-annotations` v0.1.0 has no LICENSE file in its module zip. A curated
  MIT override records the upstream LICENSE URL in `supply-chain/license-overrides.json`.
  This needs your review.
- `make sec-license`: 76 manifest components, 0 denied; 19/19 rejected alternatives denied;
  84 SBOM components, 0 denied.
- `make sec-vuln` first **failed**: govulncheck found GO-2026-7051 in `golang.org/x/net` v0.62.0
  (pulled in by Temporal), reachable via `mcpgw.Upstream.Do`. After upgrading to v0.64.0:
  "No vulnerabilities found", and Trivy reports 0 high/critical.
- `make verify-all` → `verify-all: PASS`:
  - Lint: gofumpt, vet, staticcheck, buf lint, opa, regal, generated code current, size limits
    (CLAUDE.md 115 lines; all source files under 300 lines).
  - `buf breaking` runs against main for the first time and passes (the new protos are additive).
  - Unit tests run with race detection. Coverage is **91.3%** overall:

    | Package | Coverage |
    |---|---|
    | signing | 100 |
    | sandbox | 98.0 |
    | registry/tools | 94.7 |
    | agentgw | 93.9 |
    | prompts | 92.9 |
    | hitl | 92.6 |
    | a2agw | 92.5 |
    | orchestrator | 92.3 |
    | mcpgw | 88.4 |
    | cmd/surya-agentgw | 28.8 (its `main` wiring of Temporal and OIDC is exercised only by config-error tests) |

  - test-int: PASS. test-rls: PASS. Rego: 42/42, 100%. Tooling: 32/32.
  - gosec clean, Trivy misconfig clean, gitleaks tree and history clean.
  - DAST: PASS.

## What this does not prove (open items)

1. **No live MCP servers or A2A peers.** The upstreams are wire-format fakes built from the
   2026-07-28 schema and examples, over TLS. The peers are in-process.
2. **No Temporal server.** The workflow runs in the SDK's deterministic test environment, which
   covers replay rules, timers, signals and cancellation. The worker and client wiring in
   `cmd/surya-agentgw` has not run against a real cluster.
3. **Sandbox is spec-only.** It does not run on gVisor or Kata nodes, and Cilium's enforcement
   is not exercised here (M5 deploy). The MCP gateway does not yet launch tools inside these
   sandboxes. It forwards to remote MCP servers named by the signed manifest.
4. **Upstream credentials:** only `credential: none` is configurable in M3. The lease, revoke
   and drift-listing path is implemented and tested with a broker backend. Binding backends to
   environments belongs to envmgr (M4).
5. **Drift is checked on `tools/list`**, not on a schedule. A scheduled reconciler is M4.
6. **Signing keys** for manifests, prompts and the card come from configuration and the
   environment. Release-pipeline signing and KMS custody are M5.
