import json

import pytest
from langchain_core.messages import HumanMessage
from langchain_core.tools import ToolException
from surya_sdk import SuryaError, ToolResult

from surya_langgraph import tools as t
from surya_langgraph.chat import _message

from .conftest import call, jsonr, say


def test_bind_tools_and_options(gov, gw):
    lc_tools = gov.tools("demo-ops")
    m = gov.chat_model("fast", temperature=0)
    with gov.run():
        for choice, want in (
            ("any", "required"),
            ("auto", "auto"),
            ("demo-ops__read_metrics", {"type": "function", "function": {"name": "demo-ops__read_metrics"}}),
        ):
            gw.replies = [say("x")]
            m.bind_tools(lc_tools, tool_choice=choice).invoke([HumanMessage("hi")], stop=["END"])
            body = gw.chats[-1]
            assert body["tool_choice"] == want and body["stop"] == ["END"]
            assert body["model"] == "fast" and body["temperature"] == 0
    assert m._identifying_params == {"model": "fast"} and m._llm_type == "surya"


def test_message_decoding():
    bad = call("f", {})
    bad["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = "[1, 2]"
    msg = _message(bad)
    assert msg.tool_calls == [] and msg.invalid_tool_calls[0]["error"] == "arguments are not a JSON object"
    broken = call("f", {})
    broken["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = "{nope"
    assert _message(broken).invalid_tool_calls[0]["args"] == "{nope"
    assert _message(say("hi")).usage_metadata["input_tokens"] == 3
    for doc in ({}, {"choices": []}, {"choices": [None]}):
        with pytest.raises(SuryaError):
            _message(doc)


def test_tool_text():
    assert t._text(ToolResult([{"type": "text", "text": "a"}])) == "a"
    assert json.loads(t._text(ToolResult([], {"cpu": 1}))) == {"cpu": 1}
    assert json.loads(t._text(ToolResult([{"type": "image", "data": "x"}]))) == [{"data": "x", "type": "image"}]
    with pytest.raises(ToolException, match="boom"):
        t._text(ToolResult([{"type": "text", "text": "boom"}], is_error=True))
    assert t.has_checkpointer() is False


def test_expired_approval_and_endless_pending(gov, gw, monkeypatch):
    gw.approval = "expired"
    (_, restart) = gov.tools("demo-ops")
    with gov.run():
        with pytest.raises(ToolException, match="Nobody approved"):
            restart._run(service="api")
        # A gateway that keeps answering "approval required" even with the id: the tool gives up.
        gw.approval = "approved"
        monkeypatch.setattr(
            gw,
            "mcp",
            lambda body: jsonr(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "error": {"code": -32010, "message": "x", "data": {"approvalId": "ap1", "argsSha256": "d"}},
                },
            ),
        )
        with pytest.raises(ToolException, match="Nobody approved"):
            restart._run(service="api")


def test_interrupts_are_bounded(gov, gw, monkeypatch):
    monkeypatch.setattr(t, "has_checkpointer", lambda: True)
    monkeypatch.setattr(t, "interrupt", lambda value: None)  # every resume, still pending
    (_, restart) = gov.tools("demo-ops")
    with gov.run(), pytest.raises(ToolException, match="Nobody approved"):
        restart._run(service="api")
