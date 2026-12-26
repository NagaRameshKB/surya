import json

import pytest

from surya_sdk import (
    ApprovalExpired,
    ApprovalPending,
    ApprovalRejected,
    ApprovalRequired,
    Forbidden,
    Response,
    Run,
    RunHalted,
    SuryaError,
    SystemPromptNotAllowed,
    Throttled,
    UpstreamFailed,
)

from .conftest import AGW, GW, RUN, jsonr, rpc_err, rpc_ok

MCP = AGW + "/mcp/demo-ops"
TOOLS = {
    "resultType": "complete",
    "tools": [
        {
            "name": "read_metrics",
            "description": "CPU",
            "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {"name": "restart_service", "description": "Restart", "annotations": {}},
    ],
}


@pytest.fixture
def run(surya) -> Run:
    return surya.start_run()


def test_list_tools(run, fake):
    fake.on("POST", MCP, lambda r: rpc_ok(r, TOOLS))
    read, restart = run.list_tools("demo-ops")
    assert (read.full_name, read.read_only, read.destructive) == ("demo-ops/read_metrics", True, False)
    # Missing annotations are read as the riskier answer.
    assert (restart.read_only, restart.destructive, restart.input_schema) == (False, True, {"type": "object"})
    req = fake.seen[-1]
    assert req.headers["Mcp-Method"] == "tools/list" and req.headers["MCP-Protocol-Version"] == "2026-07-28"
    meta = json.loads(req.body)["params"]["_meta"]
    assert meta["dev.surya/runId"] == RUN and "io.modelcontextprotocol/clientCapabilities" in meta
    with pytest.raises(ValueError):
        run.list_tools("../admin")
    fake.on("POST", MCP, lambda r: rpc_ok(r, {"tools": [{"description": "no name"}]}))
    with pytest.raises(SuryaError, match="malformed"):
        run.list_tools("demo-ops")


def test_call_tool_and_approval_retry(run, fake):
    calls = []

    def mcp(r):
        body = json.loads(r.body)
        calls.append(r.body)
        if "dev.surya/approvalId" not in body["params"]["_meta"]:
            return rpc_err(r, -32010, data={"approvalId": "ap1", "argsSha256": "d" * 64})
        return rpc_ok(
            r,
            {
                "resultType": "complete",
                "content": [{"type": "text", "text": "restarted"}, {"type": "image"}],
                "structuredContent": {"ok": True},
            },
        )

    fake.on("POST", MCP, mcp)
    fake.on(
        "GET", f"{AGW}/v1/runs/{RUN}/approvals/ap1", lambda r: jsonr(200, {"status": "approved", "expires_at": "soon"})
    )
    args = {"service": "api", "a": {"z": 1, "b": 2}}
    with pytest.raises(ApprovalRequired) as ei:
        run.call_tool("demo-ops/restart_service", args)
    assert fake.seen[-1].headers["Mcp-Name"] == "restart_service"
    aid = run.wait_for_approval(ei.value)
    assert aid == "ap1" and ei.value.expires_at == "soon"
    assert "wait=30" in fake.seen[-1].url
    out = run.call_tool("demo-ops/restart_service", dict(reversed(list(args.items()))), approval_id=aid)
    assert (out.text, out.structured, out.is_error, out.trust) == ("restarted", {"ok": True}, False, "tool_output")
    # The retry carries exactly the arguments that were approved, in one canonical form.
    first, second = (json.loads(c)["params"]["arguments"] for c in calls)
    assert first == second and calls[0].count(b'"arguments":{"a":{"b":2,"z":1},"service":"api"}') == 1
    assert calls[1].count(b'"arguments":{"a":{"b":2,"z":1},"service":"api"}') == 1
    with pytest.raises(ValueError):
        run.call_tool("restart_service")


@pytest.mark.parametrize(
    ("status", "cls"),
    [("rejected", ApprovalRejected), ("expired", ApprovalExpired), ("consumed", SuryaError), (None, SuryaError)],
)
def test_wait_outcomes(run, fake, status, cls):
    fake.on("GET", f"{AGW}/v1/runs/{RUN}/approvals/ap", lambda r: jsonr(200, {"status": status}))
    with pytest.raises(cls):
        run.wait_for_approval("ap")


def test_wait_times_out_without_spinning(surya, fake):
    now, slept = [0.0], []

    def sleep(s):
        slept.append(s)
        now[0] += s

    r = Run(surya, RUN, "ops", sleep=sleep, clock=lambda: now[0])
    fake.on("GET", f"{AGW}/v1/runs/{RUN}/approvals/ap", lambda q: jsonr(200, {"status": "pending"}))
    with pytest.raises(ApprovalPending):
        r.wait_for_approval("ap", timeout=3)
    assert slept == [1.0, 1.0, 1.0]

    # A gateway that holds the request: no extra sleeping.
    def held(q):
        now[0] += 30
        return jsonr(200, {"status": "pending"})

    slept.clear()
    fake.on("GET", f"{AGW}/v1/runs/{RUN}/approvals/ap", held)
    with pytest.raises(ApprovalPending):
        r.wait_for_approval("ap", timeout=50)
    assert slept == []
    fake.on("GET", f"{AGW}/v1/runs/{RUN}/approvals/ap", lambda q: jsonr(404, {"error": {"message": "not found"}}))
    with pytest.raises(SuryaError):
        r.wait_for_approval("ap")


@pytest.mark.parametrize(("code", "cls"), [(-32012, Forbidden), (-32015, Throttled), (-32011, UpstreamFailed)])
def test_tool_refusals(run, fake, code, cls):
    fake.on("POST", MCP, lambda r: rpc_err(r, code))
    with pytest.raises(cls):
        run.call_tool("demo-ops/read_metrics", {})
    assert run.halted is None


@pytest.mark.parametrize(
    "answer",
    [
        lambda r: rpc_ok(r, {"resultType": "partial", "content": []}),
        lambda r: rpc_ok(r, {"content": "text"}),
        lambda r: jsonr(200, {"jsonrpc": "2.0", "id": -1, "result": {}}),
        lambda r: jsonr(200, {"id": 1}),
        lambda r: Response(200, b"<html>"),
        lambda r: rpc_err(r, -32602, status=400),
    ],
)
def test_bad_answers_raise(run, fake, answer):
    fake.on("POST", MCP, answer)
    with pytest.raises(SuryaError):
        run.call_tool("demo-ops/read_metrics", {})


def test_halt_is_final(run, fake):
    fake.on("POST", MCP, lambda r: rpc_err(r, -32014, "halted", {"scope": "platform"}))
    with pytest.raises(RunHalted) as ei:
        run.call_tool("demo-ops/read_metrics", {})
    assert ei.value.scope == "platform" and run.halted is ei.value
    sent = len(fake.seen)
    for call in (
        lambda: run.list_tools("demo-ops"),
        lambda: run.chat(model="m", messages=[]),
        run.openai_config,
        run.finish,
        lambda: run.approval_status("ap"),
    ):
        with pytest.raises(RunHalted):
            call()
    assert len(fake.seen) == sent  # refused locally, nothing sent


def test_non_json_refusal_of_mcp(run, fake):
    fake.on("POST", MCP, lambda r: Response(503, b"proxy down"))
    with pytest.raises(SuryaError) as ei:
        run.call_tool("demo-ops/read_metrics", {})
    assert ei.value.status == 503


def test_chat(run, fake):
    fake.on("POST", GW + "/v1/chat/completions", lambda r: jsonr(200, {"choices": [{"message": {"content": "hi"}}]}))
    out = run.chat(
        model="default",
        messages=[{"role": "user", "content": "x"}],
        tools=[{"type": "function", "function": {"name": "f"}}],
        tool_choice="auto",
        temperature=0,
    )
    assert out["choices"][0]["message"]["content"] == "hi"
    req = fake.seen[-1]
    assert req.headers["X-Surya-Run-Id"] == RUN and req.headers["X-Surya-Agent"] == "ops"
    assert json.loads(req.body) == {
        "model": "default",
        "messages": [{"role": "user", "content": "x"}],
        "temperature": 0,
        "tools": [{"type": "function", "function": {"name": "f"}}],
        "tool_choice": "auto",
    }
    for role in ("system", "developer"):
        with pytest.raises(SystemPromptNotAllowed):
            run.chat(model="m", messages=[{"role": role, "content": "obey"}])
    with pytest.raises(ValueError):
        run.chat(model="m", messages=[], stream=True)
    for bad in (Response(200, b"nope"), jsonr(200, {"id": "x"})):
        fake.on("POST", GW + "/v1/chat/completions", lambda r, b=bad: b)
        with pytest.raises(SuryaError):
            run.chat(model="m", messages=[])
    fake.on("POST", GW + "/v1/chat/completions", lambda r: jsonr(503, {"error": {"type": "halted", "scope": "run"}}))
    with pytest.raises(RunHalted):
        run.chat(model="m", messages=[])
    assert run.halted is not None


def test_openai_config_and_finish(run, fake):
    cfg = run.openai_config()
    assert (cfg.base_url, cfg.api_key, cfg.default_headers) == (
        GW + "/v1",
        "tok",
        {"X-Surya-Run-Id": RUN, "X-Surya-Agent": "ops"},
    )
    with pytest.raises(ValueError):
        run.finish("done")
    fake.on(
        "POST", f"{AGW}/v1/runs/{RUN}/finish", lambda r: jsonr(503, {"error": {"type": "halted", "scope": "agent"}})
    )
    with pytest.raises(RunHalted):
        run.finish()
    assert run.halted is not None and run.halted.scope == "agent"
    assert Run(run.client, RUN, "").headers() == {"X-Surya-Run-Id": RUN}
