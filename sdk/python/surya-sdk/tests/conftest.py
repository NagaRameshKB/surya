"""A fake pair of gateways: a transport that records requests and answers from handlers."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from surya_sdk import Request, Response, Surya

GW, AGW = "https://gw.test", "https://agentgw.test"
RUN = "11111111-2222-4333-8444-555555555555"

Handler = Callable[[Request], Response]


def jsonr(status: int, doc: Any) -> Response:
    return Response(status, json.dumps(doc).encode(), {"Content-Type": "application/json"})


def rpc_ok(req: Request, result: dict[str, Any]) -> Response:
    return jsonr(200, {"jsonrpc": "2.0", "id": json.loads(req.body or b"{}")["id"], "result": result})


def rpc_err(req: Request, code: int, message: str = "no", data: Any = None, status: int = 200) -> Response:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return jsonr(status, {"jsonrpc": "2.0", "id": json.loads(req.body or b"{}")["id"], "error": err})


class Fake:
    def __init__(self) -> None:
        self.routes: dict[tuple[str, str], Handler] = {}
        self.seen: list[Request] = []

    def on(self, method: str, url: str, handler: Handler) -> None:
        self.routes[(method, url)] = handler

    def __call__(self, req: Request) -> Response:
        self.seen.append(req)
        key = (req.method, req.url.split("?")[0])
        if key not in self.routes:
            return jsonr(404, {"error": {"message": "not found"}})
        return self.routes[key](req)

    def bodies(self, url: str) -> list[dict[str, Any]]:
        return [json.loads(r.body or b"{}") for r in self.seen if r.url.split("?")[0] == url]


@pytest.fixture
def fake() -> Fake:
    f = Fake()
    f.on(
        "POST",
        AGW + "/v1/runs",
        lambda r: jsonr(
            201, {"run_id": RUN, "agent": "ops", "state": "TASK_STATE_WORKING", "started_at": "2026-12-25T00:00:00Z"}
        ),
    )
    f.on("POST", f"{AGW}/v1/runs/{RUN}/finish", lambda r: jsonr(200, {"run_id": RUN, "outcome": "x"}))
    return f


@pytest.fixture
def surya(fake: Fake) -> Surya:
    return Surya(gw_url=GW, agentgw_url=AGW + "/", token="tok", agent="ops", transport=fake)
