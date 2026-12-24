# Design: real-provider and MCP compatibility suite (OSS-04, #41)

Status: **approved** by Ram on 2026-12-22, decisions D1 to D3 as recommended. PRs A, B
and C are built (PR #96); the first live provider run waits for the `compat` environment. With them the two servers that failed in the trial below work:
Everything's `get-header-params` receives its header, and Playwright 0.0.88 lists and runs its tools.
Ram chose OpenAI and Gemini (AI Studio key) and a cap of $20 a month per provider on 2026-12-22.
Ram can also get an Anthropic key, so Anthropic is tested too, with the same limits. That
answers the provider and spend part of question 4 in
[v0.2-plan.md](../requirements/v0.2-plan.md).

## What was checked first

SURYA has only ever met stand-in servers. Before designing the suite, nine of the ten proposed
MCP servers were started at their current releases and called through the real `mcpgw.Gateway`
(signed manifests, OPA, audit, approvals, a throw-away PostgreSQL). The model providers were
checked against their documentation only: no API key was available.

### MCP servers (run on 2026-12-22)

| Server | Version | Result through the gateway |
|---|---|---|
| Everything | 2.5.0 | lists and calls work; **`get-header-params` fails** (gap G3); elicitation tools are refused, as designed (the gateway does not support `input_required`) |
| Filesystem | 2.5.0 | read works; `write_file` pauses, is approved, then writes |
| Memory | 2.2.4 | `create_entities` pauses, is approved, then `read_graph` shows it |
| Sequential Thinking | 2.2.2 | works after approval (it declares itself not read-only) |
| Git | 2026.12.18 | `git_status` works; `git_create_branch` pauses and is forwarded once approved |
| Fetch | 2026.12.18 | forwarded; the server's own robots.txt refusal comes back as a tool error |
| Time | 2026.12.18 | works |
| GitHub | 1.14.0 | all 27 read-only tools register. Calls not run (no token); they are likely to hit G3, because the server lists `Mcp-Param-owner` and `Mcp-Param-repo` among its headers |
| Playwright | 0.0.88 | **fails**: HTTP 400, "Server not initialized". It speaks MCP 2025-11-25 only (gap G4) |
| Remote server | – | not run: this environment's network blocks it |

All of these serve Streamable HTTP themselves, so no stdio bridge is needed. The four npm
reference servers need Node 24. None of the tools was quarantined by the drift check.

### Gaps found in the gateways

| # | Gap | Evidence |
|---|---|---|
| G1 | **OpenAI:** the adapter sends `max_tokens`. OpenAI has deprecated it for `max_completion_tokens`, and GPT-5.x models are reported to answer 400. The gateway always sets a limit, so every call would be affected. | [API reference](https://developers.openai.com/api/reference/python/resources/chat/subresources/completions/methods/create); [report](https://dev.to/oolongtea2026/the-one-parameter-that-broke-every-gpt-5-call-5ead). Not yet confirmed on `gpt-6-luna` |
| G2 | **OpenAI:** on Chat Completions, `gpt-6-luna` calls functions only with `reasoning_effort: none`, and its default is `medium`. The adapter never sends the field. | [model page](https://developers.openai.com/api/docs/models/gpt-6-luna.md) |
| G3 | **MCP:** the gateway ignores `x-mcp-header`. The 2026-07-28 spec says clients MUST copy such arguments into `Mcp-Param-*` headers and servers MUST reject a call without them. | [spec](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http); reproduced with Everything |
| G4 | **MCP:** servers that only speak 2025-11-25 (`initialize` and sessions) cannot be reached. | reproduced with Playwright |
| G5 | **Gemini:** Gemini 3 models attach a thought signature to tool calls (`extra_content.google.thought_signature`) and reject the next turn without it. The gateway drops it. | [Google forum](https://discuss.ai.google.dev/t/openai-api-compatibility-broken-due-to-thought-signature-on-gemini-3-pro-preview/109823). Not yet confirmed on `gemini-3.5-flash-lite` |
| G6 | **Anthropic:** on every request with tools the adapter sends `thinking: disabled`. Claude Opus 5.5 and Sonnet 5.5, the two models in our shipped example config, answer 400 to that, as do Opus 5.6 and Sonnet 5.6. They also refuse a forced tool choice (`required` or a named tool). | [migration guide](https://platform.claude.com/docs/en/models/sonnet-5-5/migration-guide). Not yet confirmed with a live call |

`gemini-2.5-flash-lite` would avoid G5, but since 18 September 2026 Google limits the 2.5 models
to users who already used them ([changelog](https://ai.google.dev/gemini-api/docs/changelog)).
New SURYA users could not repeat the result, so the suite uses `gemini-3.5-flash-lite`.

## Decision

### 1. Fix the gateway gaps first (PR A)

- **G1, G2.** `openai_compatible` models get two optional settings in `gatewayconfig.v1.json`:
  `max_tokens_field` (`max_tokens`, the default, or `max_completion_tokens`) and `effort`, which
  exists for Anthropic today and gains `none`. With `effort` set, the adapter sends
  `reasoning_effort`. Defaults do not change, so Ollama, vLLM and llama.cpp are unaffected.
- **G3.** `mcpgw` reads `x-mcp-header` from the **signed** schema, never from the server's own
  list, and sets the headers from the canonical arguments, encoded as the spec requires (Base64
  form for anything that is not plain ASCII, which also stops header injection). A manifest with
  an invalid annotation is refused at registration. The gateway removes the annotation from its
  own `tools/list`, because it reads arguments from the body: its clients need not send headers.
- **G5.** (`tool_call_signatures: true`) Tool calls carry an opaque, size-limited provider signature. It goes to the client and
  back as Google's `extra_content`, and is sent upstream only to a model whose config says it
  uses signatures. It is never logged, traced or read as an instruction. If a live call shows
  that `gemini-3.5-flash-lite` does not need it, this part is dropped.
- **G6.** Anthropic models get an optional `thinking: always` setting, for models that cannot turn
  it off. The adapter then leaves adaptive thinking on for tool requests and, as today, sends no
  earlier thinking blocks back, for every turn alike. The router does not offer such a model a
  request that forces a tool choice; if no other model fits, the caller gets a clear error. The
  shipped example config sets it for its two Claude models. Without the setting nothing changes.
  Anthropic advises returning the thinking blocks in a tool loop. They are only valid while the
  system prompt is unchanged, and SURYA adds its untrusted-content instruction to it as soon as
  a tool result arrives, so returning them could fail the call. The cost is that the model loses
  its earlier reasoning between tool steps. The live Sonnet row has to confirm this works.

### 2. Older MCP servers, by opt-in (PR B)

`mcp_servers[]` in the agentgw config gains `protocol: "2025-11-25"`; the default stays
2026-07-28. For such a server each governed call opens its own session: `initialize`, the call,
then `DELETE`. The gateway stays stateless, and policy, approval, audit, leases and the halt path
do not change. The operator picks the version; a server can never talk the gateway down to it.
Requests that the server sends on the stream are ignored, and a server that answers `initialize`
with any other revision is refused. After a halt or a timeout the session is closed in the
background, so a slow server cannot delay the halt. Cost: two or three extra round trips
per call, and server state such as an open browser page does not survive between calls unless the
server shares it (Playwright has `--shared-browser-context`).

### 3. The suite (PR C)

`test/compat/` (build tag `compat`), `make test-compat-mcp` and `make test-compat-llm`. Both run
the real gateways from their shipped constructors, on a throw-away PostgreSQL.

**Providers:** each feature is one row in the matrix.

| Feature | Passes when |
|---|---|
| Completion | an answer and non-zero token usage come back, and the budget ledger is charged |
| Streaming | more than one chunk arrives, usage is reported, the stream ends with `[DONE]` |
| Tool calls | a forced tool call (a model may make several in one turn) has valid arguments and its own id, and the model answers after the result, streamed and not |
| Failover | with a dead first model, the provider serves the call |
| Caching | the same question again is a cache hit with no upstream call |
| HITL | a write tool that the model asked for pauses, is approved, runs once, and the model finishes |

Models: `gpt-6-luna`, `gemini-3.5-flash-lite`, `claude-haiku-5-5`, and Ollama with a small open
model on the runner (free, no key). Haiku 5.5 still accepts disabled thinking and forced tools, so
it cannot show G6. The tool-call row therefore also runs on `claude-sonnet-5-5`, with the tool
choice left to the model. vLLM runs the same six checks (added 2026-12-23, see "vLLM" below).

Tool results count as untrusted input, which SURYA routes only to models marked
`injection_hardened`. The suite's own config sets that flag to reach the models under test. The
matrix will say that it is not a security rating, and the flag does not change in the shipped configs.

**MCP servers:** discovery and drift check, a read call, a write call that pauses and runs once
after approval, a wrong argument refused before it reaches the server, and an audit record for
each call. Read-only servers show "n/a" for the write row. The tenth server is **Cloudflare
Docs** (`https://docs.mcp.cloudflare.com/mcp`): public, apparently without an account, and
[reported](https://contextiq.trango-compute.com/blog/mcp-2026-07-28-spec-stateless-server-discover)
to speak 2026-07-28. Its first run in CI has to confirm both.

Manifests are written once from each pinned version, reviewed, committed under
`test/compat/manifests/`, and signed with a test key at run time. Risk levels are set by us, not
copied from the server. When a version bump changes a tool, the drift check fails the row, which
is the behaviour an operator would see.

Assertions check structure, never wording, because model output varies. A call is retried once
only on 429 or 5xx, and the matrix then marks the row "passed on retry".

### 4. The nightly workflow

`.github/workflows/compat.yml`: nightly and by hand, on `main` only, Actions pinned by SHA.

| Job | Runs | Has |
|---|---|---|
| `providers` | SURYA's own code only; writes against our own small MCP server | environment `compat`: `OPENAI_API_KEY`, `GEMINI_API_KEY`, `ANTHROPIC_API_KEY` |
| `local-models` | Ollama, from the pinned compose image | no provider keys |
| `vllm` | vLLM's CPU image and Qwen3 1.7B, both by digest | no provider keys |
| `mcp` | third-party servers | no provider keys; the job's read-only `GITHUB_TOKEN` for the GitHub server only |
| `report` | the matrix and issue scripts | `contents: write`, `issues: write`; no keys, no third-party code |

Third-party code and provider keys never share a job (built with a fourth job, so that Ollama
does not run beside the keys). npm packages are installed from a lock file
with `--ignore-scripts`, Python packages with `--require-hashes`, and the GitHub server through
the Go checksum database. Dependabot bumps all three.

**Spending.** Three limits, tightest first: a fixed number of calls with small `max_tokens`;
SURYA's own budget ledger, set to $0.20 per provider per run, which refuses further calls; and
Ram's $20 cap at the provider. About 25 calls of 800 input and 200 output tokens cost roughly
$0.02 a night on Gemini ($0.30 / $2.50 per million tokens) and less than $0.01 on OpenAI and on
Haiku 5.5 (both $0.10 / $0.50). The Sonnet 5.5 row ($2 / $10) adds about $0.02 for four calls. That
is about $1 a month or less each. The ledger limit bounds nightly runs at about $6 a month each.

**Results.** `report` writes the matrix (Markdown, JSON, SVG, with the date of the run) to a
data-only branch, `compat-results`. The README shows the SVG and links to the table. The workflow
therefore never pushes to `main`. A failed row opens one issue labelled `compat`, or comments on
the open one, like `scan-report.sh`. A missing key shows "not run", never "pass". Error text is
passed through the PII redactor and never includes request headers.

## Threats

| Threat | Control |
|---|---|
| A compromised MCP package steals the provider keys | separate jobs; the keys exist only in `providers` |
| A pull request reads the keys | no `pull_request` trigger; the `compat` environment allows `main` only |
| A run spends without limit | call count, SURYA budget, provider cap |
| A hostile server result changes the report | `report` reads JSON checked against a schema and escapes every value |
| Header injection through a tool argument (G3) | the spec's Base64 form, tested with CR/LF and non-ASCII input |
| A server downgrades the protocol (G4) | the version comes from config only |

## Found while building PR C (2026-12-22)

- Nine servers pass every row that applies, GitHub 1.14.0 included: it reads this repository
  through the gateway with the `Mcp-Param-*` headers of G3. Cloudflare Docs is unreachable from
  the development network, so its manifest is unconfirmed until the first nightly run.
- GitHub 1.14.0 refuses `get_file_contents` on repositories with SHA-256 object ids, such as this
  one ("malformed Git blob SHA"). That is a limit of the server; the suite uses `list_branches`.
- `make test-compat-self` runs on every pull request: a stand-in model with one defect at a time
  proves that each provider check can fail, and that both spending limits in our hands hold.

## First live run (2026-12-23)

- OpenAI (`gpt-6-luna`), Gemini (`gemini-3.5-flash-lite`) and Claude Haiku 5.5 passed all six checks
  the first time, and Claude Sonnet 5.5 its tool-call check,
  which confirms the settings for G1, G2, G5 and G6.
- Ollama failed every check with HTTP 503: the gateway could not serve a model priced at 0,
  because the budget ledger refuses to hold 0. The shipped compose, Helm and example configs price
  Ollama at 0, so they were affected too. Such a model now skips the hold; an environment without
  a budget is still refused (`TestFreeModelNeedsNoReservation`).
- Playwright listened on IPv6 only (`localhost`); the suite now starts it on 127.0.0.1.
- Cloudflare Docs speaks MCP 2026-07-28 without an account. Its real schema replaces our guess.

## vLLM (2026-12-23)

Ram asked whether vLLM can use the soak test's AWS machine. It can: that machine (4 vCPU, 16 GB)
needs no GPU for a small model. A GitHub runner has the same size, so the suite uses that instead:

| | GitHub runner (chosen) | Soak machine (m7i.xlarge spot) | GPU (g4dn.xlarge spot) |
|---|---|---|---|
| Cost | free for a public repository | about $0.08 an hour | about $0.26 an hour |
| AWS spot limit (default) | not used | 5 vCPUs, so one machine: blocked while a soak runs | 0 vCPUs: needs a request to AWS |
| Approval | none, runs every night | the `soak` environment asks each time | a new role and environment |

Measured on 4 vCPUs and 16 GB with vLLM 0.35.0 and Qwen3 1.7B: all six checks pass in 22 s with
AVX-512 (bfloat16, about 8 GB of memory) and in 78 s held to AVX2 (float32, about 12 GB). GitHub
assigns both kinds of CPU. bfloat16 without AVX-512 did not start within 15 minutes on 2026-12-24.
Weights come from Docker Hub (`ai/qwen3`) because a digest pins every file.

## Tests (regression gates)

| Test | Suite |
|---|---|
| G6: thinking per setting, no forced choice sent, router skips the model, clear error | unit, `internal/llmgw` |
| G1, G2, G5: request bodies per setting, signature round trip, not sent to other models, size limit | unit, `internal/llmgw` |
| G3: header set, nested, omitted when null, encoded, invalid annotation refused | unit, `internal/mcpgw` and `registry/tools`; attack in `test/dast` |
| G4: handshake, session closed on error and on halt, server requests ignored, no downgrade | unit, `internal/mcpgw`; attack in `test/dast` |
| Matrix and issue scripts: pass, fail, not run, hostile text | tooling |
| Workflow: no job has both keys and third-party code | tooling |

## Decisions (Ram, 2026-12-22: all as recommended)

- **D1.** Support 2025-11-25 servers by opt-in (PR B): yes. Many servers have not moved
  yet, and Playwright is on the list.
- **D2.** Ship with OpenAI, Gemini, Anthropic and Ollama, and list vLLM as "not tested": yes.
- **D3.** Publish results on the `compat-results` branch: yes, because `main` takes
  changes only through pull requests, and a pull request every night would be noise.

## Order

PR A (G1, G2, G3, G5, G6), PR B (G4), PR C (suite, workflow, README matrix, runbook).
PR C needs the `compat` environment and its three secrets for its first provider run; everything
else can be built and tested without them.
