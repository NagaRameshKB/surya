import asyncio
import contextlib

import pytest

from surya_sdk import AsyncSurya, RunHalted

from .conftest import AGW, GW, RUN, jsonr, rpc_err, rpc_ok


def test_async_run(surya, fake):
    fake.on(
        "POST", AGW + "/mcp/demo-ops", lambda r: rpc_ok(r, {"tools": [], "content": [{"type": "text", "text": "ok"}]})
    )
    fake.on("POST", GW + "/v1/chat/completions", lambda r: jsonr(200, {"choices": []}))
    fake.on("GET", f"{AGW}/v1/runs/{RUN}/approvals/ap", lambda r: jsonr(200, {"status": "approved"}))
    a = AsyncSurya(surya)

    async def main():
        async with a.run() as r:
            assert (r.id, r.agent, r.halted) == (RUN, "ops", None)
            assert await r.list_tools("demo-ops") == []
            assert (await r.call_tool("demo-ops/x", {"k": 1})).text == "ok"
            assert await r.wait_for_approval("ap") == "ap"
            assert await r.chat(model="m", messages=[]) == {"choices": []}
            assert (await r.openai_config()).api_key == "tok"
            assert r.headers()["X-Surya-Run-Id"] == RUN

    asyncio.run(main())
    assert fake.bodies(f"{AGW}/v1/runs/{RUN}/finish") == [{"outcome": "completed"}]


def test_async_failed_and_halted(surya, fake):
    a = AsyncSurya(surya)

    async def failing():
        async with a.run():
            raise KeyError("x")

    with pytest.raises(KeyError):
        asyncio.run(failing())
    assert fake.bodies(f"{AGW}/v1/runs/{RUN}/finish") == [{"outcome": "failed"}]
    fake.on("POST", f"{AGW}/v1/runs/{RUN}/finish", lambda r: jsonr(503, {}))
    with pytest.raises(KeyError):
        asyncio.run(failing())

    fake.on("POST", AGW + "/mcp/demo-ops", lambda r: rpc_err(r, -32014, data={"scope": "run"}))

    async def halted():
        async with a.run() as r:
            await r.call_tool("demo-ops/x")

    before = len(fake.bodies(f"{AGW}/v1/runs/{RUN}/finish"))
    with pytest.raises(RunHalted):
        asyncio.run(halted())

    async def swallowed():
        async with a.run() as r:
            with contextlib.suppress(RunHalted):
                await r.call_tool("demo-ops/x")

    asyncio.run(swallowed())
    assert len(fake.bodies(f"{AGW}/v1/runs/{RUN}/finish")) == before


def test_async_from_env():
    env = {"SURYA_GW_URL": GW, "SURYA_AGENTGW_URL": AGW, "SURYA_TOKEN": "t"}
    assert AsyncSurya.from_env(env=env).sync.agentgw_url == AGW
    assert AsyncSurya(gw_url=GW, agentgw_url=AGW, token="t").sync.gw_url == GW
