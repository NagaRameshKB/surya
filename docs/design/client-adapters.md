# Design: Python client and LangGraph adapter (OSS-03)

Issue: [#40](https://github.com/NagaRameshKB/surya/issues/40). Requirement:
[OSS-03](../requirements/oss-adoption.md#oss-03-adapters-for-langgraph-and-the-openai-agents-sdk).
Plan: [v0.2-plan.md](../requirements/v0.2-plan.md) (track C, decision 2: adapters live under
`sdk/`). Status: proposed; the PR review is the approval gate (Rule 22). No code until it is
approved.

Scope of this document: the shared Python client **`surya-sdk`** and the LangGraph adapter
**`surya-langgraph`**, both for v0.2.0 (due 2027-01-31). The OpenAI Agents SDK adapter is the
first thing to slip (answer 6 of the plan) and gets its own short design for v0.2.1; section 13
lists what it reuses. TypeScript is later.

## 1. Problem

A LangGraph developer who wants to try SURYA today has to hand-write HTTP calls to two gateways
and decode SURYA-specific errors. Reading the gateways for this design found that the obvious
"point the framework at an OpenAI-compatible URL" route does not work yet:

| # | Finding (checked on `main` at a5c444b) | Effect on an adapter |
|---|---|---|
| F1 | `surya-gw` has no tool calling. `chatRequest` (`internal/llmgw/httpapi/chat.go`) has no `tools`/`tool_choice`, messages carry text only, `DisallowUnknownFields` turns `tools` into a 400, and `llmgw.Message` is `{Role, Content}`. | Every LangGraph agent with tools (`create_agent`, `ToolNode`) fails on its first model call. |
| F2 | Client `system`/`developer` messages are refused (`normalize` in `internal/llmgw/gateway.go`); the system prompt is the agent's signed prompt, selected by `X-Surya-Agent` (invariant 4). | Correct by design. `create_agent(..., system_prompt=...)` must be refused with a clear message, not stripped silently. |
| F3 | An outside agent has no run. `mcpgw` takes `dev.surya/runId` only from `agent_runtime` callers and checks nothing about it; `surya-gw` takes no run id at all. Runs exist only as Temporal workflows. | A run-scoped halt (`POST /v1/halts/runs/{id}`) cannot reach an outside agent; only a global halt does. A client could also pick a fresh run id per call. |
| F4 | A gated call answers `-32010 {approvalId, argsSha256}`. Seeing the outcome needs `GET /v1/approvals/{id}`, which needs `hitl.read` (the reviewer inbox). A repeated call without `dev.surya/approvalId` opens a **new** approval every time. | An agent identity would need inbox rights to wait. LangGraph re-runs a node on resume, so each resume would add a duplicate approval to the inbox. |
| F5 | The gateway speaks only MCP `2026-07-28` (`internal/mcpgw/protocol.go`). `langchain-mcp-adapters` 0.3.2 pins `mcp<2.0.0`; `mcp` 1.30.0 supports up to `2025-11-25`. `mcp` 2.3.0 supports `2026-07-28`. | LangChain's MCP adapter cannot talk to `surya-agentgw`. |
| F6 | A halt is `503 {"type":"halted"}` on `surya-gw` and `-32014` on `surya-agentgw`, without the scope. | A client cannot tell "this run is over" from "the platform is paused". |

## 2. Goals and non-goals

Goals (the acceptance criteria of #40):
1. LangGraph's own hello-world agent runs governed after a change of a few lines, documented
   in `sdk/python/langgraph/README.md`.
2. Integration tests against a running SURYA (the quick start stack) prove: a write tool pauses
   for approval, a halt stops the agent, and the audit ledger records each call.
3. The adapters take no trust decisions; all enforcement stays in the gateways (invariant 10).
4. Both packages publish to PyPI from `release-sdk.yml` through the trusted publishers Ram
   registered (`surya-sdk` from GitHub environment `pypi`, `surya-langgraph` from
   `pypi-langgraph`), with their own version tags.

Non-goals: the OpenAI Agents SDK adapter (v0.2.1), TypeScript, LangGraph Platform/Server
deployments, A2A from the client side, governing tools that run inside the client process
(section 9, decision D3).

## 3. Safety properties (the contract)

- **P1. No trust in the client.** Nothing the SDK does or skips can widen what a call may do.
  Approval, halt, policy, budget and quarantine are decided by the gateways; a modified or
  malicious SDK gets the same answers as no SDK. Every test of a gateway change (section 6)
  calls the gateway directly, never through the SDK.
- **P2. A halt is terminal for the run.** No adapter path turns a halt into a tool message the
  model can reason around, a retry, or a resumable interrupt.
- **P3. A pause never approves itself.** Resuming a LangGraph interrupt does not approve
  anything: the resume value is ignored, and the call proceeds only if a reviewer approved the
  exact call (approval id, tool, argument digest, requester) in SURYA.
- **P4. Trusted channel untouched.** The SDK never sends a system or developer message and
  never puts reviewer text, approval data or halt reasons into model input (invariant 10).
- **P5. Fail closed, visibly.** Every SURYA refusal is a typed exception; nothing is swallowed
  into an empty result. Unknown error codes raise `SuryaError`, never succeed.

## 4. Decision D1: what a client receives on a pause or a halt (the main decision)

### Pause (a gated tool call)

| Option | How | For | Against |
|---|---|---|---|
| **A. Error, then retry with the approval id (recommended)** | Today's `-32010 {approvalId, argsSha256}` plus `expiresAt`. The client waits (G3 status endpoint) and repeats the call with `_meta.dev.surya/approvalId`. Gateway dedupes repeats (G2). | Already how the orchestrator works; stateless gateway (good for the HPA in #42); maps cleanly to a LangGraph interrupt; no long-held connections. | The client repeats the call, so the arguments must be byte-identical after canonicalisation (they are: the gateway hashes the canonical form). |
| B. Gateway holds the call open until decided | The `tools/call` request blocks for minutes or hours. | Simplest client. | Ties a replica and a connection per pending approval; breaks proxy timeouts; a 24 h approval TTL cannot fit in an HTTP request; does not map to interrupts. |
| C. MCP `input_required` (2026-07-28 multi-round-trip) | Gateway answers `resultType: input_required` with a `requestState`. | Spec-native. | The spec means input from the *client's* user; SURYA's reviewer is a different person. Clients that render it would ask the requester to approve their own call. Revisit if MCP grows a third-party approval shape. |

### Halt (run or platform)

| Option | How | For | Against |
|---|---|---|---|
| **A. Terminal typed error with scope (recommended)** | `surya-gw`: `503 {"error":{"type":"halted","scope":"run"\|"agent"\|"platform"}}` (also as the SSE error event mid-stream). `surya-agentgw`: `-32014 {"scope":"run"\|"agent"\|"platform"}`. The SDK raises `RunHalted(scope)`; the run is finished as `HALTED` (G1). | Matches P2; scope lets an app say "the platform is paused, try a new run later" without retrying this run. | After a platform halt is lifted the app must start a new run; the old run does not resume. |
| B. Halt as a resumable interrupt | Map a halt to `interrupt()`. | One mechanism for both. | Violates P2: resuming would retry a halted run; a run halt is never lifted. |

**Decided (Ram, 2026-12-18): A for both.** The rest of this document assumes it.

## 5. Wire contract (what the SDK relies on)

```
surya-gw     POST /v1/chat/completions          OpenAI-compatible; tools added by G4
             headers: Authorization, X-Surya-Agent, X-Surya-Run-Id (G1)
surya-agentgw POST /mcp/{server}                MCP 2026-07-28 tools/list, tools/call
             _meta: dev.surya/runId (G1), dev.surya/approvalId (on retry)
             POST /v1/runs                      {"agent","launch"} -> {"run_id","agent","started_at"} (G1)
             POST /v1/runs/{id}/finish          {"outcome":"completed"|"failed"} (G1)
             GET  /v1/runs/{id}/approvals/{aid}?wait=30  -> {"status","expires_at"} (G3)
```

Error mapping in the SDK (one table, shared by every adapter):

| Gateway answer | SDK exception | Adapter behaviour |
|---|---|---|
| `-32010` | `ApprovalRequired(approval_id, tool, args_sha256, expires_at)` | pause (section 8) |
| G3 `rejected` / `expired` | `ApprovalRejected` / `ApprovalExpired` | tool error to the model, fixed text |
| `-32014`, `503 halted`, `403 run_ended` | `RunHalted(scope)` | raise out of the graph (P2) |
| `-32012`, `403` | `Forbidden` | tool error to the model, fixed text |
| `-32015`, `429 throttled` | `Throttled` | raise; no automatic retry (the governor decided) |
| `402 budget_exhausted` | `BudgetExhausted` | raise |
| `-32013`, `503 unavailable` | `Unavailable` | raise; retry is the app's choice |
| `-32011`, `502` | `UpstreamFailed` | tool error / raise |
| `401` | `Unauthenticated` | token provider refreshes once, then raise |
| anything else | `SuryaError` | raise (P5) |

## 6. Gateway changes (Go, before the SDK)

**G1. Client runs.** `POST /v1/runs` on `surya-agentgw` (new action `run.register`, granted to
a new role `agent_client` and to `developer`, `operator` and `tenant_admin`; not to
`agent_runtime`, the orchestrator's identity, which may act on behalf of a human and so must
never be handed to an outside agent) inserts a row in
`surya.agent_runs` with `kind = 'client'`, `agent` from the request, `requested_by` = caller
subject, state `RUNNING`, a server-generated UUID, and an audit event `run.register` first
(invariant 7). Migration adds `kind text NOT NULL DEFAULT 'workflow' CHECK (kind IN
('workflow','client'))`; RLS is unchanged (the table already has it). Both gateways accept a
run id (MCP `_meta`, `surya-gw` header `X-Surya-Run-Id`) **only** if the row exists in the
caller's tenant and environment, belongs to the caller subject and is `RUNNING`; otherwise
`-32012`/`403` (fail closed). The check uses a per-replica cache of at most 30 s for positive
answers only, so the kill switch hot path stays on NATS (the halt check runs first and does not
read PostgreSQL). Calls without a run id keep working as today, so nothing breaks; the strict
profile can require one (`require_run: true`, Rego). The console shows client runs with a
"client" badge and its existing halt button works on them. `finish` sets the state; a halt sets
`HALTED` from the gateway that refuses the next call. `hitl.Store.OnDecision` skips client runs
(no workflow to signal).

As built (PR B): the run registry is `internal/runs`; the halt-to-`HALTED` state update, the
console badge (the API already returns `kind`) and the strict-profile rules (`require_run`,
refusing local tools) move to a follow-up PR C, so PR B changes no policy profile.

As built (PR C): agent registration (`agent-registration.md`, phases 2 and 3) replaced the
strict-profile rules: where `agent_registration` is `required`, a run id, recorded tools and
declared local tools are already enforced, so PR C adds no `require_run`. A gateway that refuses a
client run's call because of the kill switch, or stops it mid-call, ends the run as
`TASK_STATE_HALTED` with the halt's scope in `detail` and an audit `run.finish` record, whatever the
scope (run, agent or platform): a halt is final (D1). The refusal is sent whether or not that record
can be written (2 s at most), so the kill switch still never waits on PostgreSQL. Later calls of the
run get halted with scope `run` from the run check, also after a platform halt is lifted; to
anyone else the run stays unknown. A sentinel quarantine or a run limit keeps closing the run as
failed. The console shows a "client" badge and the halted state; a halt from the console shows on a
client run at the agent's next call, as there is no workflow to cancel.

**G2. Approval dedupe.** `hitl.Store.Request` returns the existing pending approval when one
matches (tenant, environment, run, requester, tool, args digest), instead of inserting a new
one. One partial unique index on pending rows makes it race-free.

**G3. Requester's approval status.** `GET /v1/runs/{run}/approvals/{id}?wait=N` (N ≤ 30 s,
long-poll on the row) answers `{status, expires_at}` only to the approval's `requested_by` in
the run's scope; anyone else gets 404. No arguments, no reviewer, no reason (P4), so an agent
identity never needs `hitl.read`.

**G4. Tool calling on `surya-gw`.** OpenAI-style `tools`, `tool_choice`, assistant
`tool_calls` and `tool` messages with `tool_call_id`, in requests, responses and SSE deltas;
translated for the Anthropic provider. Rules that keep invariants intact:
- `tool` messages stay enveloped as untrusted data (as today); the tainted flag still flows to
  the router.
- Tool definitions and choice are part of the request digest. As built (PR A): a request that
  offers tools or carries tool calls is never cached, because its answers are steps of an agent
  loop; plain chat digests are unchanged, so existing cache entries stay valid.
- Linked tool results keep role `tool` and their call id (providers need the pairing), with the
  content enveloped as before; unlinked tool turns become user turns as today. Every call must
  get exactly one result before the next turn.
- The Anthropic adapter turns adaptive thinking off on tool requests: thinking blocks would have
  to be sent back with each tool turn, and the OpenAI-compatible API has nowhere to carry them.
- Streamed tool calls are sent whole in one delta after the text, before the finish chunk.
- Function names must match a registry tool (`server__tool`) or, per decision D3, are local.
  The `strict`-profile refusal of local tools needs the registry in `surya-gw` and lands with
  PR B.
- `surya-demo`'s mock model learns to answer with a native tool call for the walkthrough.

**G5. Halt scope** in both error bodies (F6).

Each change ships with unit tests and DAST cases for the new routes (run id of another subject,
other tenant, finished run; approval status as a non-requester), a chaos case (PostgreSQL down:
run registration and run-id checks refuse, halts still apply), and RLS proofs for `kind`.

## 7. `surya-sdk` (import name `surya_sdk`)

The import name cannot be `surya`: PyPI's `surya-ocr` already installs a `surya` package.

```python
from surya_sdk import Surya

surya = Surya.from_env()          # SURYA_GW_URL, SURYA_AGENTGW_URL, SURYA_TOKEN or token provider,
                                  # SURYA_CA_BUNDLE, SURYA_AGENT
with surya.run(agent="ops-assistant") as run:             # POST /v1/runs ... finish on exit
    tools = run.list_tools("demo-ops")                     # MCP tools/list
    out = run.call_tool("demo-ops/read_metrics", {"service": "api"})
    reply = run.chat(model="default", messages=[...], tools=[...])   # surya-gw
```

- `Surya` and `AsyncSurya` (LangGraph runs both sync and async); one `httpx` client per
  instance; TLS 1.3 minimum, verification always on (custom CA bundle allowed, never `verify=False`).
- Token providers: static token, a callable, OAuth2 client credentials with caching and early
  refresh. The quick start adds `surya dev token agent`, a Dex static user `agent` with groups
  `surya:role:agent_client` (password grant on the existing `surya-quickstart-cli` client).
- A small MCP client of its own (tools/list, tools/call, the `Mcp-Method`/`Mcp-Name`/version
  headers) on `httpx`. Decision D2 compares this with depending on `mcp>=2.3`.
- `run.wait_for_approval(e, timeout)` long-polls G3; `run.call_tool(..., approval_id=...)`
  retries.
- `run.openai_client()` returns base URL and headers for any OpenAI-compatible client
  (used by the LangGraph adapter through `langchain-openai`).
- Tool output comes back as `ToolResult(content, structured, is_error, trust="tool_output")`;
  the SDK never unwraps it into instructions.
- Runtime dependency: `httpx` only (BSD-3-Clause). Python ≥ 3.11 (LangGraph 1.3 needs 3.11).

As built (PR 3): `httpx` needs `certifi`, which is MPL-2.0 and refused by the licence gate, so
`surya-sdk` has **no** runtime dependency: HTTPS through the standard library (`urllib`, `ssl`
with TLS 1.3 minimum, redirects not followed, any transport replaceable), and `AsyncSurya` runs
the same client in worker threads. The build backend is `uv_build` (hatchling needs `pathspec`,
MPL-2.0). `mypy` is left out of the lock for the same reason (`pathspec`, and `typing-extensions`
under PSF-2.0); the code is typed and checked with ruff. The method for an OpenAI-compatible client
is `run.openai_config()`. `langchain-core` itself depends on `certifi` and `typing-extensions`,
so `surya-langgraph` waits on a licence-gate decision.

## 8. `surya-langgraph` (import name `surya_langgraph`)

Hello world, before and after (LangGraph's own `create_agent` example):

```diff
-from langchain.chat_models import init_chat_model
+from surya_langgraph import Governed
 from langchain.agents import create_agent
 from langgraph.checkpoint.memory import InMemorySaver

-model = init_chat_model("openai:gpt-4o-mini")
-agent = create_agent(model, tools=[get_weather], system_prompt="You are helpful.")
+gov = Governed.from_env(agent="weather-assistant")     # the system prompt lives in the signed pack
+agent = create_agent(gov.chat_model(), tools=gov.tools("weather"),
+                     checkpointer=InMemorySaver())
-agent.invoke({"messages": [...]})
+with gov.run() as cfg: agent.invoke({"messages": [...]}, cfg)
```

- `chat_model()` is a `ChatOpenAI` pointed at `surya-gw` with the agent and run headers. A
  `SystemMessage` raises `SystemPromptNotAllowed` locally with a pointer to the pack docs (F2).
- `tools(server)` returns LangChain `BaseTool`s built from `tools/list` (names `server__tool`).
  Their descriptions come from the gateway, which serves the signed registry's view.
- **Pause:** the tool catches `ApprovalRequired` and calls `interrupt({"type":
  "surya.approval_required", "approval_id", "tool", "expires_at"})`. On resume LangGraph re-runs
  the node; the repeated call gets the same approval id (G2); the tool then checks G3 (P3: the
  resume value is ignored) and retries with the approval id if approved, interrupts again if
  still pending, and returns a fixed-text tool error if rejected or expired. Without a
  checkpointer the tool blocks on G3 up to `approval_timeout` (default 10 min), then raises
  `ApprovalPending` (decision D4).
- **Halt:** the tools raise `RunHalted`, and `ToolNode`'s error handling is set so it never
  turns `RunHalted` into a tool message; `invoke` raises it (P2, integration test 4). Even if
  an app swallowed it, every later call of that run is refused by the gateways.
- `gov.run()` registers the run, yields a `RunnableConfig` with `thread_id` = run id, and
  finishes the run on exit.
- Dependencies: `surya-sdk`, `langgraph>=1.3,<2`, `langchain-core`, `langchain-openai` (all
  MIT; `openai` Apache-2.0, `tiktoken` MIT). Not `langchain-mcp-adapters` (F5).

As built (PR 4):
- **Licences.** Ram decided on 2026-12-26: the Python client packages may use `PSF-2.0`
  (`typing-extensions`) and two reviewed exceptions, `certifi` (MPL-2.0) and `meteorjson`
  (`MPL-2.0 AND (Apache-2.0 OR MIT)`, via `langsmith`), and `langchain-openai` is dropped. The
  gate scopes this: `scripts/license-audit.sh` marks Python packages found only under
  `sdk/python/` as `pypi-client`, and only that scope gets `client_packages` in
  `policy/data/surya/license/data.json` (exceptions keyed by name, exact licence). Shipped images
  keep the plain allowlist.
- **Model.** Without `langchain-openai`, `chat_model()` is `GovernedChatModel`, a
  `BaseChatModel` that sends each call through `Run.chat` (one path, one token and one error
  table with the SDK); `bind_tools` passes OpenAI-format tools to `surya-gw`.
- **Pause.** The gateway reuses an approval only while it is pending; once it is decided, a
  repeated call asks for a new one. So `Governed` remembers, per run, tool and argument hash, the
  approval it asked for, and a resumed node asks about that one: a rejection stays a rejection
  (the quick-start suite caught this). The memory is per process; after a restart a pending call
  asks again. Resume with a value other than `None`: LangGraph 1.3 fails on a second
  `Command(resume=None)`.
- **Quick start.** A user `agent` (role `agent_client`), an agent for outside clients
  `sdk-hello` (signed prompt, `demo-ops` tools, restart under approval) and
  `quickstart.sh token <user>` (`surya dev token`: an ID token valid at both gateways). Section 11's
  integration tests are `test/sdk`, run by `make test-sdk-int` inside `make test-quickstart`.
- **TLS.** The quick start's gateways run `post_quantum_tls: required`, so a client needs OpenSSL
  3.5 or later. uv's managed Pythons have it; Ubuntu 24.04's system Python does not.
  `make test-sdk-int` uses a managed Python, so it also proves the hybrid handshake from Python.

## 9. Trust boundaries (invariant 10)

The SDK carries context (bearer token, agent, run id, approval id) and decodes answers. Run
identity is checked by the gateways (G1); approval binding (id, tool, digest, requester) is
checked by `Consume`; halts by the kill-switch plane; model output, tool output and reviewer
decisions never enter the system channel. **Decision D3** is about tools that run inside the
client (plain Python functions): SURYA cannot gate what it does not execute.

## 10. Packaging, CI and release

- Layout: `sdk/python/surya-sdk/` and `sdk/python/surya-langgraph/`, each a `pyproject.toml`
  (hatchling, Apache-2.0), `src/` layout, `uv.lock` with hashes.
- Tools: `uv` pinned by version and SHA-256 in `scripts/tools.lock`; `ruff`, `mypy --strict`
  and `pytest` run from the lock. `make test-sdk` (unit, ≥ 85 % line coverage per package with
  a committed floor) joins `verify-all`; `make test-sdk-int` runs the integration suite against
  the quick start stack in the existing `test-quickstart` CI job.
- Licence gate: both packages and their locked dependencies in the SBOM (`syft` over the
  `uv.lock` environments) through `make sec-license`; `pip-audit` style vulnerability check by
  `trivy fs` over the lock files in `sec-vuln`. Dependabot gets the `uv` ecosystem.
- Tags `sdk-py/vX.Y.Z` and `langgraph-py/vX.Y.Z`. `release-sdk.yml` (Actions pinned by SHA)
  builds with `uv build`, runs the tests, and publishes with `pypa/gh-action-pypi-publish`
  through trusted publishing (no tokens) from environment `pypi` or `pypi-langgraph`, with
  PyPI attestations. The workflow's file name must stay `release-sdk.yml` (it is what the
  trusted publishers name).
- `test/components.json`: entries for both packages (integration suite tests) and for the new
  routes (DAST, chaos).

## 11. Tests (each fails without its change)

- Gateway: section 6.
- SDK unit: error-code table (section 5) both ways, unknown codes raise, no `verify=False`
  path, token refresh once on 401, canonical arguments identical on retry.
- Integration (`test/sdk`, against `make quickstart`): (1) LangGraph hello world answers via a
  read tool; (2) a write tool interrupts, an approver approves through the API, resume
  completes and the audit ledger shows `run.register`, `tool.call` with the approval id,
  `tool.result`; (3) resume without approval interrupts again, a rejection returns the fixed
  tool error; (4) a run halt mid-graph raises `RunHalted("run")` and the next call with that run
  id is refused; (5) a resume value of `"approved"` does not approve (P3); (6) a run id of
  another subject is refused; (7) a `SystemMessage` is refused locally.

## 12. Threats (STRIDE)

| Threat | Mitigation |
|---|---|
| Spoof another agent's run | G1 binds run to subject, tenant, environment; DAST case. |
| Evade a run halt by rotating run ids | Ids are server-issued and checked; a new run is a visible new row in the console, and the governor and sentinel see it. An agent-level halt is not in scope (follow-up issue). |
| Self-approval through resume | P3; resume value ignored; `Consume` binds requester; policy already forbids self-approval. |
| Approval inbox flooding by re-runs | G2 dedupe. |
| Reviewer text injected into the model | G3 returns no reason (P4). |
| Information leak via approval status | G3 answers only the requester; others get 404 like unknown ids. |
| Tampered SDK | P1: all checks are server-side. |

## 13. Delivery (both packages by 28 January)

| PR | Content | Size | Dates |
|---|---|---|---|
| 1 | G4 tool calling on `surya-gw` (OpenAI + Anthropic, SSE deltas), G5, `surya-demo` tool calls | L | 29 Dec – 8 Jan |
| 2 | G1 client runs (migration, routes, run-id checks in both gateways, console badge), G2, G3 | M | 5 – 14 Jan |
| 3 | `surya-sdk` 0.1.0, tooling (`uv`, lock, licence gate), `release-sdk.yml` | M | 12 – 20 Jan |
| 4 | `surya-langgraph` 0.1.0, integration suite, README hello world | M | 19 – 27 Jan |
| — | Tag and publish both; README links | S | 28 Jan |

PRs 1 and 2 are independent and can run in parallel. The OpenAI Agents SDK adapter (v0.2.1)
reuses everything above: `openai-agents` 0.27 takes an OpenAI-compatible client (G4) and its
own MCP support needs `mcp>=2.2`, which speaks `2026-07-28`. Its tool-approval hook maps to the
same G3 wait.

## 14. Open decisions

- **D1. Pause and halt on the wire** (section 4). **Decided (Ram, 2026-12-18):** error + retry
  with approval id; halt as a terminal typed error with scope.
- **D2. MCP client in the SDK.** Recommended: a small own client on `httpx` (two methods, exact
  SURYA error mapping, one dependency). Alternative: depend on `mcp>=2.3` (spec-complete, but
  pulls `pydantic`, `anyio`, `starlette`-side extras and moves faster than we can test).
- **D3. Tools that run in the client process.** Recommended: allowed in the `default` profile
  as "local" tools (their definitions are sent as untrusted data and audited by name and
  argument digest on the model call, but SURYA cannot gate their execution, and the README says
  so); refused in the `strict` profile. Alternative: refuse everywhere, so only registry tools
  can be bound (stronger, but LangGraph's hello world needs a pack edit first).
- **D4. LangGraph pause without a checkpointer.** Recommended: block on the approval status up
  to 10 min, then raise `ApprovalPending`. Alternative: always require a checkpointer.

## 15. Done when

All section 11 tests pass in CI, both packages are on PyPI with attestations from
`release-sdk.yml`, the README hello world runs against `make quickstart`, and `docs/STATUS.md`
records OSS-03 part 1 done with the Agents SDK adapter on v0.2.1.
