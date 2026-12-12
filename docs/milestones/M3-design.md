# M3 design: MCP and A2A gateways, signed registries, HITL, orchestrator, sandbox spec

Status: APPROVED 2026-12-12 (Ram, "Approve M3 as recommended"). Build notes: §8. Verification: `M3-cove-report.md`
Depends on: M1 (tenancy, authn, authz, audit, secrets) and M2 (llmgw), approved 2026-12-12.
Protocol baselines: MCP `2026-07-28` and A2A `v1.0` (M0-design §0). The MCP changelog was re-checked 2026-12-13.

## 1. Scope

| In M3 | Deferred |
|---|---|
| **Tool registry**: Ed25519-signed tool manifests per environment. It is the only source of `access_mode`, `destructive` and `requires_hitl`. A tool is quarantined when its MCP annotations or schema drift. | Registry UI (M6) |
| **Prompt registry**: signed system prompts keyed by (agent, commit_sha). They are verified before every load, and llmgw accepts only verified prompts in the trusted channel. | Signing in the release pipeline (M5) |
| **MCP gateway**: MCP 2026-07-28 Streamable HTTP, stateless. It does `server/discover`, `tools/list` (registry view) and `tools/call` (enforced), with header/body consistency and a version check. Tool output is returned as tainted data. | `resources/*`, `prompts/*`, `subscriptions/listen` and MRTR pass-through return "method not found" |
| **HITL**: approval requests bound to the argument digest and single-use. Decisions are authorized as `hitl.decide` (no self-approval; MFA in prod) and audited with subject, `acr` and digest. | Console approval UI (M6) |
| **Orchestrator**: Temporal workflow `AgentRun`: plan → tool steps through the MCP gateway → durable HITL wait → draft → Tier-B factored CoVe → final answer. | Multi-agent delegation over A2A from inside a run (M4) |
| **A2A gateway**: JWS-over-JCS signed Agent Card, peer-card verification against a trust list, `SendMessage` / `GetTask` / `CancelTask` over HTTP+JSON, `A2A-Version: 1.0`, uniform not-found. | Streaming, push notifications |
| **Sandbox**: per-task Kubernetes spec (gVisor/Kata `runtimeClassName`, no host mounts, no SA token, read-only root, all caps dropped, deadline = lease TTL) plus a default-deny Cilium egress policy from the manifest's `egress_allow`, and an orphan reaper. | Running it on a cluster, which needs gVisor/Kata nodes (M5 deploy) |
| `cmd/surya-agentgw` serves `/mcp/{server}`, `/v1/approvals`, `/.well-known/agent-card.json` and A2A routes behind OIDC | |

## 2. Request paths

**Tool call** (agent run → MCP gateway → upstream MCP server):

```
POST /mcp/{server}   Mcp-Method: tools/call   Mcp-Name: <tool>
 1 body ≤ 1 MiB, JSON-RPC 2.0; header ≠ body → -32020 HeaderMismatch
 2 _meta protocolVersion ≠ 2026-07-28 → -32022 UnsupportedProtocolVersion
 3 authn principal; registry lookup (server, tool, env): unknown / quarantined → deny
 4 authz tool.call.read | tool.call.write (risk from registry only)
 5 risk ∈ {write, destructive, requires_hitl}: approval required unless _meta carries an
   approved, unconsumed approval for the same (tool, args digest, requester) → consume it
   else create approval → error -32010 "approval required" {approvalId}   (implementation range)
 6 audit "tool.call" (tool, server, args digest, risk, approval id)        BEFORE forwarding
 7 lease credential for the server (secrets broker, 60–300 s) → forward to registry server_url
 8 result: only content/structuredContent/isError kept, size-capped, tagged
   _meta["dev.surya/trust"]="tool_output"; audit "tool.result" (digest, isError)
```

**Agent run** (Temporal): `Plan` activity (llmgw, verified system prompt) → strict JSON plan.
Each step must name a tool bound to the agent in its pack and active in the registry. For each
step, the `CallTool` activity goes through the MCP gateway client; tools are never called
directly. If an approval is required, the workflow records the id and waits durably on the
`hitl-decision` signal, with a timeout leading to `TASK_STATE_REJECTED`. Then `Draft` → `Verify`: N questions are
answered **each in a separate call with no draft in context** (factored CoVe), then `Revise`.
Tool outputs enter the LLM only as `role: tool` (tainted → hardened models, M2).

**A2A**: a peer authenticates with OIDC, sends `A2A-Version: 1.0` and calls `POST /message:send`.
This creates task `TASK_STATE_SUBMITTED` (RLS-scoped) and starts `AgentRun`, with the peer text
treated as external/tainted. `GET /tasks/{id}` and `POST /tasks/{id}:cancel` return the same 404
body for "does not exist" and "not yours".

## 3. Contracts

- `contracts/proto/surya/v1/registry.proto`: `SignedManifest`, `PromptRecord`, `ToolStatus`.
- `contracts/proto/surya/v1/hitl.proto`: `Approval`, `ApprovalStatus`, `ApprovalDecision`.
- `contracts/proto/surya/v1/run.proto`: `AgentRunInput`, `PlanStep`, `AgentRunResult`.
- `contracts/jsonschema/agentgwconfig.v1.json`: the `surya-agentgw` configuration.
- Migration `0007_registry_hitl_a2a.sql`: `tool_registry`, `prompt_registry`, `hitl_approvals`,
  `a2a_tasks`. All are FORCE RLS on tenant and environment.

**Signatures.** For manifests and prompts: `Ed25519(key, "surya.<kind>.v1\n" || sha256(canonical))`.
The signer key ids and public keys come from the gateway's trust configuration, never from the
artifact. Agent Cards: JWS (alg `EdDSA`) with a detached payload, where the payload is the RFC 8785 JCS
form of the card without `signatures`. JCS is implemented in-house (`internal/a2agw/jcs.go`)
and tested against the RFC 8785 number examples.

## 4. Invariants

| # | Invariant | Mechanism | Proof |
|---|---|---|---|
| 5 | Tool risk only from the signed registry; write ⇒ HITL | registry signature check on register; gateway ignores MCP annotations for risk; annotation/schema drift ⇒ quarantine + audit | registry tests; DAST: rogue server says `readOnlyHint` for a write tool |
| 4 | System prompts verified before every load | prompt registry checks sha256 + signature on each load; llmgw resolves `agent` → deployment → verified prompt | tamper tests (text, hash, signature, key) |
| 7 | Audit before action | `tool.call` appended before forwarding; `hitl.decision` before status change | count upstream calls on audit failure |
| 10 | Untrusted never in trusted channel | tool and A2A content tagged and passed only as `role: tool`/tainted; plan JSON parsed strictly; unknown tools rejected | orchestrator tests with injected plans |
| 1, 2 | RLS with env | new tables FORCE RLS; approvals and tasks scoped to env | catalog + `test/rls` |
| 6 | Fail closed | registry, authz, audit, lease or approval-store errors ⇒ deny; HITL timeout ⇒ reject | unit + DAST |
| R1 | Non-repudiable approvals | decision audit carries reviewer subject, `acr`, args digest; approval single-use and digest-bound; requester ≠ reviewer (policy) | HITL tests |

## 5. STRIDE delta (TB10: gateway ⇄ MCP servers, TB11: gateway ⇄ A2A peers)

| Threat | Control |
|---|---|
| S4 rogue MCP server | server URL comes only from the signed manifest; the client cannot name an upstream; credentials are task-scoped leases |
| S2 fake peer card | JWS verified against a trust list; a `jku` must be on the allowlist; JCS canonical bytes |
| T2 annotation downgrade | registry is authoritative; drift ⇒ quarantine |
| T  argument swap after approval | approval bound to sha256 of canonical arguments and requester; single use |
| R1 approval denial | audited decision with subject + `acr` |
| I4t task existence leak | uniform 404 body |
| D  tool output flood | 1 MiB output cap; per-call timeout |
| E1 injection via tool output | tainted tagging, hardened routing (M2), plan validated against pack bindings |
| E3 sandbox escape | gVisor/Kata spec, no host mounts or SA token, default-deny egress (spec-level proof only in M3) |

## 6. Failure modes

| Failure | Behaviour |
|---|---|
| Upstream MCP server down / 5xx | JSON-RPC error -32011, audited `tool.result` with error; no retry for write tools |
| Approval expired or already consumed | -32010 with a new approval id |
| Temporal worker crash | workflow replays; activities carry idempotency keys (run id + step) |
| HITL timeout (default 24 h) | run ends `TASK_STATE_REJECTED`, audited |
| Prompt verification fails | llmgw returns 403; `prompt.verify_failed` audited; no model call |
| Registry signature invalid on register | rejected; nothing stored |

## 7. Dependencies

| Module | License | Notes |
|---|---|---|
| `go.temporal.io/sdk` v1.53.0 | MIT | already approved as a stack component (M0) |
| transitive: `go.temporal.io/api`, gRPC, `nexus-rpc/sdk-go`, `robfig/cron`, … | Apache-2.0 / MIT / BSD | gate passes |
| `nexus-rpc/nexus-proto-annotations` v0.1.0 | MIT (curated override) | module zip predates its LICENSE file; upstream licenses the repo MIT. Override in `supply-chain/license-overrides.json` with source URL; needs CODEOWNERS review |

## 8. Changes made while building (all inside the M3 scope)

| Change | Why |
|---|---|
| Policy: `agent_runtime` gains `tool.call.read` and `tool.call.write`; a `tool.call.write` with `resource.hitl_approved` does not need the caller's MFA in prod | An agent's workload token has no `acr`. The strong factor for a prod write is the reviewer's MFA, which `hitl.decide` already requires. The gateway sets `hitl_approved` only for gated calls, and it forwards them only after consuming an approval. Rego 42/42, 100% coverage |
| `hitl_approvals.run_id` + `hitl.Store.OnDecision` | So a decision signals the waiting `AgentRun` (Temporal workflow id = run id = A2A task id) |
| `dev.surya/onBehalfOf` and `dev.surya/runId` `_meta` keys, honoured only from `agent_runtime` | Approvals record the human who started the run, so that person cannot approve their own agent's write |
| `tool_registry` grants UPDATE on the signed columns | Re-registration replaces a manifest. Integrity comes from re-verifying the signature on every read, not from grants. `tenant_id`, `environment_id` and `name` stay non-updatable |
| LLM gateway: `X-Surya-Agent` header, `Call.Agent`, `prompt_keys` in GatewayConfig, `BuildGateway` | Verified agent prompts in the trusted channel. The prompt hash is part of the cache input and the `llm.invoke` audit |
| `internal/httpx` (hardening, logging, JSON I/O, graceful serve) and `internal/agentgw` (assembly) | Shared by both binaries; no new behaviour |
| Upstream credentials: only `credential: none` is accepted in M3 config | Binding secrets backends per environment belongs to envmgr (M4). The lease path itself is implemented and tested with a broker-registered backend |
| `golang.org/x/net` v0.62.0 → v0.64.0 | GO-2026-7051 (IDNA CPU use) is reachable through the MCP upstream client. Found by `make sec-vuln` |
| `scripts/buf-breaking.sh` compares against an exported tree | buf cannot clone a SHA-256 object-format repository |
