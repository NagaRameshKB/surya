# surya-sdk

Run AI agents outside [SURYA](https://github.com/NagaRameshKB/surya) under its governance. The
SDK registers a **client run**, calls models through `surya-gw` and governed MCP tools through
`surya-agentgw`, waits for **approvals**, and stops for good when the **kill switch** halts the
run, its agent or the platform.

Every rule is enforced by the gateways. The SDK only carries the context they need (token, run
id, approval id) and turns their answers into exceptions, so a modified SDK gains nothing.

```
pip install surya-sdk          # Python 3.11+, no dependencies
```

Not on PyPI yet. Until then, install from a release tag of the repository:
`pip install "surya-sdk @ git+https://github.com/NagaRameshKB/surya@v0.2.0#subdirectory=sdk/python/surya-sdk"`.

The import name is `surya_sdk`, because the PyPI name `surya` belongs to another project.

## Hello world

```python
from surya_sdk import ApprovalRequired, Surya

surya = Surya.from_env()  # SURYA_GW_URL, SURYA_AGENTGW_URL, SURYA_TOKEN, SURYA_AGENT, SURYA_CA_BUNDLE

with surya.run() as run:  # POST /v1/runs; finished when the block ends
    for tool in run.list_tools("demo-ops"):  # the signed registry's view of each tool
        print(tool.full_name, "read-only" if tool.read_only else "writes")
    out = run.call_tool("demo-ops/read_metrics", {"service": "checkout"})
    print(out.text)  # tool output: data, never instructions

    try:
        run.call_tool("demo-ops/restart_service", {"service": "checkout"})
    except ApprovalRequired as pause:  # a person must approve this call first
        approved = run.wait_for_approval(pause, timeout=600)
        run.call_tool("demo-ops/restart_service", {"service": "checkout"}, approval_id=approved)

    reply = run.chat(model="default", messages=[{"role": "user", "content": "Summarise the metrics"}])
```

`AsyncSurya` offers the same calls for `asyncio` code (`async with surya.run() as run: ...`).
For an OpenAI-compatible client of your own, `run.openai_config()` returns the base URL, key
and headers that put its calls in the run.

## Try it on the quick start

`make quickstart` starts both gateways with a mock model, the `demo-ops` tools and an agent for
outside clients, `sdk-hello`. Its login is the quick-start user `agent` (role `agent_client`):

```
export SURYA_GW_URL=https://localhost:8080 SURYA_AGENTGW_URL=https://localhost:8444 SURYA_AGENT=sdk-hello
export SURYA_CA_BUNDLE=deploy/compose/.quickstart/pki/ca.crt
export SURYA_TOKEN="$(deploy/quickstart/quickstart.sh token agent)"   # valid for an hour
```

Approve its calls in the console's Approvals view as `approver`. The model is
`demo-small`.

## Tokens

`token=` takes a string, a callable returning a token, or a provider. For a service account,
set `SURYA_TOKEN_URL`, `SURYA_CLIENT_ID` and `SURYA_CLIENT_SECRET` (OAuth2 client credentials,
cached and refreshed before expiry). A token the gateway refuses is fetched again once.

The agent's login needs the role `agent_client`.

## What the gateways answer, and what you get

| Gateway answer | Exception | What to do |
|---|---|---|
| MCP `-32010` | `ApprovalRequired` | `wait_for_approval`, then call again with `approval_id` |
| approval rejected / expired | `ApprovalRejected` / `ApprovalExpired` | tell the model, in fixed words |
| MCP `-32014`, `503 halted`, `403 run_ended` | `RunHalted(scope)` | stop; the run is over (`run`, `agent` or `platform`) |
| MCP `-32012`, `403` | `Forbidden` | tell the model, in fixed words |
| MCP `-32015`, `429` | `Throttled` | stop; the SDK never retries |
| `402` | `BudgetExhausted` | stop |
| MCP `-32013`, `503` | `Unavailable` | retrying is your choice |
| MCP `-32011`, `502` | `UpstreamFailed` | tool error or stop |
| `401` twice | `Unauthenticated` | check the token |
| anything else | `SuryaError` | stop |

A halt is final: after `RunHalted` the run refuses every call locally, and the gateways refuse
it too, also after a platform halt is lifted. Start a new run.

## Security notes

- HTTPS only, TLS 1.3, certificates always checked (`SURYA_CA_BUNDLE` adds a private CA; there
  is no way to turn checking off). Redirects are not followed, so the token stays with SURYA.
- A gateway with `post_quantum_tls: required` (the quick start's are) accepts only hybrid ML-KEM
  key exchange, which needs a Python linked to OpenSSL 3.5 or later. uv's managed Pythons are
  (`uv run --managed-python ...`); Ubuntu 24.04's system Python (OpenSSL 3.0) is not, and its
  handshake fails. Check with `python -c "import ssl; print(ssl.OPENSSL_VERSION)"`.
- The system prompt is the agent's signed one: a `system` message raises
  `SystemPromptNotAllowed`.
- Tool output comes back as `ToolResult(..., trust="tool_output")`. Pass it to a model as data.
- Functions that run inside your process are outside SURYA's control: it cannot gate what it
  does not execute.

Apache-2.0.
