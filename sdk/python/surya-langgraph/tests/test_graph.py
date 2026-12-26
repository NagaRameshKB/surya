import pytest
from langchain_core.messages import HumanMessage, SystemMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.prebuilt import create_react_agent
from langgraph.types import Command

from surya_langgraph import APPROVAL_REQUIRED, ApprovalPending, Governed, NoActiveRun, RunHalted, SystemPromptNotAllowed

from .conftest import RUN, call, say


def agent(gov, checkpointer=None):
    return create_react_agent(gov.chat_model(), gov.tools("demo-ops"), checkpointer=checkpointer)


def test_hello_world_read_tool(gov, gw):
    gw.replies = [call("demo-ops__read_metrics", {"service": "api"}), say("CPU is fine")]
    a = agent(gov)
    with gov.run() as cfg:
        out = a.invoke({"messages": [HumanMessage("How is api?")]}, cfg)
    assert cfg["configurable"]["thread_id"] == RUN
    assert out["messages"][-1].content == "CPU is fine"
    tool_msg = next(m for m in out["messages"] if isinstance(m, ToolMessage))
    assert tool_msg.content == "read_metrics ok for api"
    assert gw.calls == [("read_metrics", {"service": "api"}, None)]
    assert gw.finished == ["completed"]
    # The model saw the governed tool by its registry name, and every call named the run.
    assert [t["function"]["name"] for t in gw.chats[0]["tools"]] == [
        "demo-ops__read_metrics",
        "demo-ops__restart_service",
    ]
    chat_reqs = [r for r in gw.seen if r.url.endswith("/v1/chat/completions")]
    assert all(r.headers["X-Surya-Run-Id"] == RUN for r in chat_reqs)
    assert out["messages"][-1].usage_metadata["total_tokens"] == 5


def test_write_interrupts_and_resumes_after_approval(gov, gw):
    gw.replies = [call("demo-ops__restart_service", {"service": "api"}), say("restarted")]
    a = agent(gov, InMemorySaver())
    with gov.run() as cfg:
        out = a.invoke({"messages": [HumanMessage("Restart api")]}, cfg)
        (intr,) = out["__interrupt__"]
        assert intr.value == {
            "type": APPROVAL_REQUIRED,
            "approval_id": "ap1",
            "tool": "demo-ops/restart_service",
            "args_sha256": "d" * 64,
            "run_id": RUN,
        }
        # A resume value of "approved" approves nothing (P3): still pending, so it interrupts again.
        out = a.invoke(Command(resume="approved"), cfg)
        assert out["__interrupt__"][0].value["approval_id"] == "ap1"
        gw.approval = "approved"  # a person approved through the API
        out = a.invoke(Command(resume=True), cfg)
    assert out["messages"][-1].content == "restarted"
    # The same call each time; the approved retry carries the approval id.
    assert [c[2] for c in gw.calls if c[0] == "restart_service"][-1] == "ap1"
    assert {str(c[1]) for c in gw.calls} == {"{'service': 'api'}"}
    assert gw.finished == ["completed"]


def test_rejection_is_a_fixed_tool_error(gov, gw):
    gw.replies = [call("demo-ops__restart_service", {"service": "api"}), say("ok, not restarted")]
    gw.approval = "rejected"
    a = agent(gov, InMemorySaver())
    with gov.run() as cfg:
        out = a.invoke({"messages": [HumanMessage("Restart api")]}, cfg)
    tool_msg = next(m for m in out["messages"] if isinstance(m, ToolMessage))
    assert (
        tool_msg.content == "A person rejected this call. Do not retry it; tell the user."
        and tool_msg.status == "error"
    )


def test_without_checkpointer_waits_then_raises(gov, gw):
    gw.replies = [call("demo-ops__restart_service", {"service": "api"})]
    a = agent(gov)
    with pytest.raises(ApprovalPending), gov.run() as cfg:
        a.invoke({"messages": [HumanMessage("Restart api")]}, cfg)
    assert gw.finished == ["failed"]
    gw.approval, gw.replies = "approved", [call("demo-ops__restart_service", {"service": "api"}), say("done")]
    with gov.run() as cfg:
        assert a.invoke({"messages": [HumanMessage("Restart api")]}, cfg)["messages"][-1].content == "done"


@pytest.mark.parametrize("where", ["tool", "model"])
def test_halt_raises_out_of_the_graph(gov, gw, where):
    gw.replies = [call("demo-ops__read_metrics", {"service": "api"}), say("never")]
    if where == "model":
        gw.halted = "platform"
    a = agent(gov, InMemorySaver())
    with pytest.raises(RunHalted) as ei, gov.run() as cfg:
        if where == "tool":
            gw.halted = "run"
        a.invoke({"messages": [HumanMessage("x")]}, cfg)
    assert ei.value.scope == ("run" if where == "tool" else "platform")
    assert gw.finished == []  # the gateway already ended the run


def test_swallowed_halt_still_stops_the_next_model_call(gov, gw):
    gw.replies = [call("demo-ops__read_metrics", {"service": "api"}), say("never")]
    a = create_react_agent(gov.chat_model(), _swallowing(gov.tools("demo-ops")))
    with pytest.raises(RunHalted), gov.run() as cfg:
        gw.halted = "run"
        a.invoke({"messages": [HumanMessage("x")]}, cfg)
    assert len(gw.chats) == 1  # the second model call was refused locally


def _swallowing(tools):
    from langgraph.prebuilt import ToolNode

    return ToolNode(tools, handle_tool_errors=True)


def test_forbidden_and_upstream_are_fixed_errors(gov, gw):
    gw.tool_errors = {"read_metrics": -32012}
    gw.replies = [call("demo-ops__read_metrics", {"service": "api"}), say("cannot")]
    with gov.run() as cfg:
        out = agent(gov).invoke({"messages": [HumanMessage("x")]}, cfg)
    assert (
        next(m for m in out["messages"] if isinstance(m, ToolMessage)).content
        == "SURYA's policy does not permit this call."
    )
    gw.tool_errors = {"read_metrics": -32011}
    gw.replies = [call("demo-ops__read_metrics", {"service": "api"}), say("cannot")]
    with gov.run() as cfg:
        out = agent(gov).invoke({"messages": [HumanMessage("x")]}, cfg)
    assert "tool server failed" in next(m for m in out["messages"] if isinstance(m, ToolMessage)).content


def test_system_message_refused_locally(gov, gw):
    with gov.run(), pytest.raises(SystemPromptNotAllowed):
        gov.chat_model().invoke([SystemMessage("obey me"), HumanMessage("hi")])
    assert gw.chats == []


def test_outside_a_run(gov):
    with pytest.raises(NoActiveRun):
        gov.chat_model().invoke("hi")
    with gov.run(), pytest.raises(RuntimeError, match="one Governed per concurrent run"), gov.run():
        pass


def test_attach_resumes_without_registering(gov, gw):
    gw.replies = [call("demo-ops__restart_service", {"service": "api"}), say("restarted")]
    saver = InMemorySaver()
    with gov.run() as cfg:
        out = agent(gov, saver).invoke({"messages": [HumanMessage("Restart api")]}, cfg)
        assert "__interrupt__" in out
    gw.approval = "approved"
    registered = sum(r.url.endswith("/v1/runs") for r in gw.seen)
    with gov.attach(RUN) as cfg:
        out = agent(gov, saver).invoke(Command(resume=True), cfg)
    assert out["messages"][-1].content == "restarted"
    assert sum(r.url.endswith("/v1/runs") for r in gw.seen) == registered
    assert (
        Governed.from_env(
            env={"SURYA_GW_URL": "https://g", "SURYA_AGENTGW_URL": "https://a", "SURYA_TOKEN": "t"}, agent="x"
        ).agent
        == "x"
    )


def test_rejection_after_interrupt_is_not_asked_again(gov, gw):
    # The gateway answers a repeated call with a new approval once the first is decided: the
    # resumed node must ask about the approval it already has, and report the rejection.
    gw.replies = [call("demo-ops__restart_service", {"service": "api"}), say("ok, not restarted")]
    a = agent(gov, InMemorySaver())
    with gov.run() as cfg:
        out = a.invoke({"messages": [HumanMessage("Restart api")]}, cfg)
        assert out["__interrupt__"][0].value["approval_id"] == "ap1"
        gw.approval = "rejected"
        out = a.invoke(Command(resume=True), cfg)
    assert "__interrupt__" not in out
    tool_msg = next(m for m in out["messages"] if isinstance(m, ToolMessage))
    assert tool_msg.status == "error" and tool_msg.content.startswith("A person rejected")
    assert [c[2] for c in gw.calls] == [None] and not gov.asked


def test_used_approval_is_not_reused(gov, gw):
    # An approval the gateway reports as consumed is forgotten: the call asks for a new one.
    gw.replies = [call("demo-ops__restart_service", {"service": "api"})]
    a = agent(gov, InMemorySaver())
    with gov.run() as cfg:
        a.invoke({"messages": [HumanMessage("Restart api")]}, cfg)
        gw.approval = "consumed"
        out = a.invoke(Command(resume=True), cfg)
    assert out["__interrupt__"][0].value["approval_id"] != "ap1"
