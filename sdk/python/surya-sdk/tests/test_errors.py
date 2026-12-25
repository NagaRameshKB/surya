import json

import pytest

from surya_sdk import errors as e


@pytest.mark.parametrize(
    ("code", "data", "cls"),
    [
        (-32011, None, e.UpstreamFailed),
        (-32012, None, e.Forbidden),
        (-32013, None, e.Unavailable),
        (-32015, None, e.Throttled),
        (-32099, None, e.SuryaError),
        (-32602, None, e.SuryaError),
    ],
)
def test_mcp_codes(code, data, cls):
    err = e.from_mcp({"code": code, "message": "m", "data": data})
    assert type(err) is cls and err.code == code


def test_mcp_approval_and_halt():
    a = e.from_mcp({"code": -32010, "data": {"approvalId": "ap1", "argsSha256": "d" * 64}}, "ops/restart")
    assert isinstance(a, e.ApprovalRequired) and (a.approval_id, a.tool, a.args_sha256) == (
        "ap1",
        "ops/restart",
        "d" * 64,
    )
    # An approval answer without an id cannot be retried: it is an error, never a pause.
    assert type(e.from_mcp({"code": -32010, "data": {}})) is e.SuryaError
    for scope in e.HALT_SCOPES:
        h = e.from_mcp({"code": -32014, "message": "halted", "data": {"scope": scope}})
        assert isinstance(h, e.RunHalted) and h.scope == scope
    # An unknown or missing scope is read as the narrowest final answer: this run is over.
    assert e.from_mcp({"code": -32014, "data": {"scope": "galaxy"}}).scope == "run"
    assert e.from_mcp({"code": -32014}).scope == "run"


@pytest.mark.parametrize("bad", [None, "x", {}, {"code": "1"}, []])
def test_mcp_malformed(bad):
    assert type(e.from_mcp(bad)) is e.SuryaError


@pytest.mark.parametrize(
    ("status", "body", "cls"),
    [
        (401, {}, e.Unauthenticated),
        (402, {"error": {"type": "budget_exhausted"}}, e.BudgetExhausted),
        (403, {"error": {"type": "permission_error"}}, e.Forbidden),
        (404, {}, e.NotFound),
        (429, {"error": {"type": "throttled"}}, e.Throttled),
        (502, {"error": {"type": "upstream_error"}}, e.UpstreamFailed),
        (503, {"error": {"type": "unavailable"}}, e.Unavailable),
        (400, {"error": {"type": "invalid_request_error"}}, e.SuryaError),
        (500, "not json", e.SuryaError),
        (418, ["list"], e.SuryaError),
    ],
)
def test_http_codes(status, body, cls):
    raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    err = e.from_http(status, raw)
    assert type(err) is cls and err.status == status


def test_http_halts():
    h = e.from_http(503, json.dumps({"error": {"type": "halted", "scope": "platform", "message": "m"}}).encode())
    assert isinstance(h, e.RunHalted) and h.scope == "platform"
    ended = e.from_http(403, json.dumps({"error": {"type": "run_ended", "message": "limit"}}).encode())
    assert isinstance(ended, e.RunHalted) and ended.scope == "run"
    assert e.error_body(b"\xff") == {}
