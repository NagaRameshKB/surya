import json

import pytest

from surya_sdk import (
    ApprovalRequired,
    Forbidden,
    RunHalted,
    StaticToken,
    Surya,
    SuryaError,
    Unauthenticated,
    Unavailable,
)

from .conftest import AGW, GW, RUN, jsonr


def test_from_env(fake):
    env = {"SURYA_GW_URL": GW, "SURYA_AGENTGW_URL": AGW, "SURYA_TOKEN": "t", "SURYA_AGENT": "ops"}
    s = Surya.from_env(env, transport=fake)
    assert (s.gw_url, s.agentgw_url, s.agent, s.token()) == (GW, AGW, "ops", "t")
    cc = Surya.from_env(
        env | {"SURYA_TOKEN_URL": "https://idp.test/token", "SURYA_CLIENT_ID": "c", "SURYA_CLIENT_SECRET": "s"},
        transport=fake,
    )
    fake.on("POST", "https://idp.test/token", lambda r: jsonr(200, {"access_token": "cc", "expires_in": 60}))
    assert cc.token() == "cc"
    with pytest.raises(ValueError, match="SURYA_TOKEN"):
        Surya.from_env({"SURYA_GW_URL": GW, "SURYA_AGENTGW_URL": AGW})
    with pytest.raises(ValueError, match="https"):
        Surya.from_env({"SURYA_TOKEN": "t", "SURYA_AGENTGW_URL": AGW})
    assert Surya.from_env(env).agent == "ops"  # default transport


def test_run_lifecycle(surya, fake):
    with surya.run(goal="look", launch="person", launched_by="human-token") as r:
        assert (r.id, r.agent, r.state) == (RUN, "ops", "TASK_STATE_WORKING")
    reg, fin = fake.seen[0], fake.seen[-1]
    assert json.loads(reg.body) == {"agent": "ops", "goal": "look", "launch": "person"}
    assert reg.headers["Authorization"] == "Bearer tok" and reg.headers["X-Surya-Launched-By"] == "human-token"
    assert fin.url == f"{AGW}/v1/runs/{RUN}/finish" and json.loads(fin.body) == {"outcome": "completed"}
    assert r.state == "TASK_STATE_COMPLETED"


def test_failed_block_finishes_failed(surya, fake):
    with pytest.raises(KeyError), surya.run():
        raise KeyError("boom")
    assert fake.bodies(f"{AGW}/v1/runs/{RUN}/finish") == [{"outcome": "failed"}]
    # A finish that fails does not hide the block's own error.
    fake.on("POST", f"{AGW}/v1/runs/{RUN}/finish", lambda r: jsonr(503, {}))
    with pytest.raises(KeyError), surya.run():
        raise KeyError("boom")


def test_halted_run_is_not_finished(surya, fake):
    with pytest.raises(RunHalted), surya.run() as r:
        r.halted = RunHalted("run")
        raise r.halted
    assert fake.bodies(f"{AGW}/v1/runs/{RUN}/finish") == []
    with surya.run() as r:  # the app swallowed the halt: still not finished, and calls stay refused
        r.halted = RunHalted("platform")
    assert fake.bodies(f"{AGW}/v1/runs/{RUN}/finish") == []
    with pytest.raises(RunHalted):
        r.finish()


def test_register_errors(surya, fake):
    fake.on("POST", AGW + "/v1/runs", lambda r: jsonr(503, {"error": {"type": "halted", "scope": "agent"}}))
    with pytest.raises(RunHalted) as ei:
        surya.start_run()
    assert ei.value.scope == "agent"
    fake.on("POST", AGW + "/v1/runs", lambda r: jsonr(403, {"error": {"message": "not permitted"}}))
    with pytest.raises(Forbidden):
        surya.start_run()
    fake.on("POST", AGW + "/v1/runs", lambda r: jsonr(201, {"agent": "ops"}))
    with pytest.raises(SuryaError, match="run id"):
        surya.start_run()
    for bad in (b"[]", b"nope"):
        fake.on("POST", AGW + "/v1/runs", lambda r, b=bad: jsonr(201, 0).__class__(201, b))
        with pytest.raises(SuryaError, match="JSON"):
            surya.start_run()


def test_refresh_once_on_401(fake):
    issued = iter(["old", "new", "newer", "newest"])

    class Rotating(StaticToken):
        def __init__(self):
            self.cur = next(issued)

        def token(self):
            return self.cur

        def invalidate(self):
            self.cur = next(issued)

    s = Surya(gw_url=GW, agentgw_url=AGW, token=Rotating(), transport=fake)
    fake.on(
        "POST",
        AGW + "/v1/runs",
        lambda r: (
            jsonr(401, {}) if r.headers["Authorization"] == "Bearer old" else jsonr(201, {"run_id": RUN, "agent": "a"})
        ),
    )
    assert s.start_run("a").id == RUN
    fake.on("POST", AGW + "/v1/runs", lambda r: jsonr(401, {}))
    before = len(fake.seen)
    with pytest.raises(Unauthenticated):
        s.start_run("a")
    assert [r.headers["Authorization"] for r in fake.seen[before:]] == ["Bearer new", "Bearer newer"]


def test_transport_outage(fake):
    def down(req):
        raise Unavailable("cannot reach agentgw.test")

    s = Surya(gw_url=GW, agentgw_url=AGW, token="t", transport=down)
    with pytest.raises(Unavailable):
        s.start_run("a")


def test_approval_required_is_raised_not_returned(surya, fake):
    from .conftest import rpc_err

    fake.on("POST", AGW + "/mcp/ops", lambda r: rpc_err(r, -32010, data={"approvalId": "ap", "argsSha256": "d"}))
    r = surya.start_run()
    with pytest.raises(ApprovalRequired) as ei:
        r.call_tool("ops/restart", {"service": "api"})
    assert ei.value.tool == "ops/restart"
