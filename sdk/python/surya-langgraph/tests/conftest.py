"""A fake pair of gateways with just enough state for graphs: runs, tools, approvals, a model."""

from __future__ import annotations

import json
from typing import Any

import pytest
from surya_sdk import Request, Response, Surya

from surya_langgraph import Governed

GW, AGW = "https://gw.test", "https://agentgw.test"
RUN = "11111111-2222-4333-8444-555555555555"
TOOLS = [
    {
        "name": "read_metrics",
        "description": "CPU of a service",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {"type": "object", "properties": {"service": {"type": "string"}}, "required": ["service"]},
    },
    {
        "name": "restart_service",
        "description": "Restart a service",
        "annotations": {"readOnlyHint": False},
        "inputSchema": {"type": "object", "properties": {"service": {"type": "string"}}, "required": ["service"]},
    },
]


def jsonr(status: int, doc: Any) -> Response:
    return Response(status, json.dumps(doc).encode())


class Gateways:
    def __init__(self) -> None:
        self.seen: list[Request] = []
        self.replies: list[dict[str, Any]] = []  # model answers, in order
        self.approval = "pending"  # status of approval ap1
        self.halted: str | None = None  # scope the kill switch answers with
        self.tool_errors: dict[str, int] = {}  # tool -> MCP error code
        self.finished: list[str] = []
        self.calls: list[tuple[str, dict[str, Any], str | None]] = []
        self.chats: list[dict[str, Any]] = []

    def __call__(self, req: Request) -> Response:
        self.seen.append(req)
        url = req.url.split("?")[0]
        body = json.loads(req.body) if req.body else {}
        if url == AGW + "/v1/runs":
            return jsonr(201, {"run_id": RUN, "agent": "ops", "state": "TASK_STATE_WORKING"})
        if url == f"{AGW}/v1/runs/{RUN}/finish":
            self.finished.append(body["outcome"])
            return jsonr(200, {})
        if url.startswith(f"{AGW}/v1/runs/{RUN}/approvals/ap"):
            status = self.approval if url.endswith("/ap1") else "pending"
            return jsonr(200, {"status": status, "expires_at": "2026-12-26T04:00:00Z"})
        if url == AGW + "/mcp/demo-ops":
            return self.mcp(body)
        if url == GW + "/v1/chat/completions":
            self.chats.append(body)
            if self.halted:
                return jsonr(503, {"error": {"type": "halted", "scope": self.halted}})
            return jsonr(200, self.replies.pop(0))
        return jsonr(404, {})

    def mcp(self, body: dict[str, Any]) -> Response:
        rid, p = body["id"], body["params"]

        def ok(res: dict[str, Any]) -> Response:
            return jsonr(200, {"jsonrpc": "2.0", "id": rid, "result": res})

        def err(code: int, data: Any = None) -> Response:
            return jsonr(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": "x", "data": data}})

        if body["method"] == "tools/list":
            return ok({"resultType": "complete", "tools": TOOLS})
        name, approval = p["name"], p["_meta"].get("dev.surya/approvalId")
        self.calls.append((name, p["arguments"], approval))
        if self.halted:
            return err(-32014, {"scope": self.halted})
        if name in self.tool_errors:
            return err(self.tool_errors[name])
        if name == "restart_service" and approval != "ap1":
            # Like the gateway: a repeat gets the pending approval; once ap1 is decided, a new one.
            again = "ap1" if self.approval == "pending" else f"ap{len(self.calls)}"
            return err(-32010, {"approvalId": again, "argsSha256": "d" * 64})
        if name == "restart_service" and self.approval == "consumed":
            return err(-32010, {"approvalId": f"ap{len(self.calls)}", "argsSha256": "d" * 64})
        if name == "restart_service":
            self.approval = "consumed"
        return ok(
            {
                "resultType": "complete",
                "content": [{"type": "text", "text": f"{name} ok for {p['arguments']['service']}"}],
            }
        )


def call(name: str, args: dict[str, Any], cid: str = "c1") -> dict[str, Any]:
    return {
        "choices": [
            {
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
                    ],
                },
            }
        ]
    }


def say(text: str) -> dict[str, Any]:
    return {
        "model": "mock",
        "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
    }


@pytest.fixture
def gw() -> Gateways:
    return Gateways()


@pytest.fixture
def gov(gw: Gateways) -> Governed:
    return Governed(Surya(gw_url=GW, agentgw_url=AGW, token="tok", agent="ops", transport=gw), approval_timeout=0)
