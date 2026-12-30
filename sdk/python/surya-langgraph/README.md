# surya-langgraph

Run a [LangGraph](https://github.com/langchain-ai/langgraph) agent under
[SURYA](https://github.com/NagaRameshKB/surya)'s governance. Its model calls go through
`surya-gw`, its tools are SURYA's governed MCP tools, a gated tool call **pauses the graph**
until a person approves it, and a **kill-switch halt** stops the graph for good.

```
pip install surya-langgraph    # Python 3.11+; brings surya-sdk, langgraph and langchain-core
```

Not on PyPI yet. Until then, install from a release tag of the repository:
`pip install "surya-langgraph @ git+https://github.com/NagaRameshKB/surya@v0.2.0#subdirectory=sdk/python/surya-langgraph"`.
Install `surya-sdk` the same way first.

Every rule is enforced by the gateways (see [surya-sdk](../surya-sdk/README.md)); this package
maps their answers onto LangGraph.

## Hello world

```python
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.prebuilt import create_react_agent
from langgraph.types import Command
from surya_langgraph import Governed

gov = Governed.from_env()  # same variables as surya-sdk: SURYA_GW_URL, SURYA_AGENTGW_URL, ...
agent = create_react_agent(gov.chat_model("demo-small"), gov.tools("demo-ops"), checkpointer=InMemorySaver())

with gov.run(goal="fix checkout") as cfg:  # a client run; thread_id = run id
    out = agent.invoke({"messages": [("user", "checkout is slow; restart it")]}, cfg)
    while "__interrupt__" in out:  # a gated call: a person decides in SURYA's console
        pause = out["__interrupt__"][0].value  # {"type": "surya.approval_required", "approval_id", "tool", ...}
        print("waiting for approval", pause["approval_id"])
        input("press Enter once it is decided")
        out = agent.invoke(Command(resume=True), cfg)  # the gateway says what was decided
    print(out["messages"][-1].content)
```

On the quick start (`make quickstart`), use the agent `sdk-hello` and the token of the user
`agent`: see "Try it on the quick start" in surya-sdk's README.

## What happens when

| Gateway answer | In the graph |
|---|---|
| tool needs approval, graph has a checkpointer | `interrupt()` with the approval; resume with any value except `None` (a LangGraph bug: `Command(resume=None)` fails on a second resume) |
| tool needs approval, no checkpointer | waits up to `approval_timeout` (default 600 s), then `ApprovalPending` |
| approval rejected / expired | a tool error the model sees, in fixed words (never the reviewer's text) |
| tool forbidden / tool server failed | a tool error, in fixed words |
| run, agent or platform halted | `RunHalted` leaves the graph, also from `ToolNode(handle_tool_errors=True)` |
| a `SystemMessage` / `prompt=` | `SystemPromptNotAllowed`: the system prompt is the agent's signed one |

The resume value is never read: whether a call may go on is asked of the gateway each time. On
resume the tool asks about the approval it already has, so a rejection is not asked for again.
That memory is per process: after a restart, `gov.attach(run_id)` goes on with the run, and a
call that was still pending asks for a new approval.

`gov.run()` finishes the run as completed, or failed if the block raised. One `Governed` has
one active run at a time; use one per concurrent run.

## TLS

As for surya-sdk: TLS 1.3 only, and a gateway with `post_quantum_tls: required` needs a Python
linked to OpenSSL 3.5 or later (uv's managed Pythons are; Ubuntu 24.04's system Python is not).

Apache-2.0.
