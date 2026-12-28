"""End to end: the hello-world LangGraph agent, approvals, halts and refusals on real gateways."""

from __future__ import annotations

import time
import warnings

import pytest
from langchain_core.messages import ToolMessage
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command
from surya_langgraph import APPROVAL_REQUIRED, Governed
from surya_sdk import ApprovalRequired, Forbidden, RunHalted, Surya
from surya_sdk.errors import Unauthenticated

from conftest import client, env

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from langgraph.prebuilt import create_react_agent

SERVER = "demo-ops"
MODEL = "demo-small"


def agent(gov: Governed):
    return create_react_agent(gov.chat_model(MODEL), gov.tools(SERVER), checkpointer=InMemorySaver())


def run_state(admin: Surya, run_id: str) -> str:
    return str(admin.rest("GET", f"/v1/runs/{run_id}")["run"]["state"])


def tool_messages(out: dict) -> list[ToolMessage]:
    return [m for m in out["messages"] if isinstance(m, ToolMessage)]


def test_read_only_tool_runs_without_approval(gov: Governed, admin: Surya) -> None:
    graph = agent(gov)
    with gov.run(goal="show metrics") as cfg:
        out = graph.invoke({"messages": [("user", "show me the metrics of checkout")]}, cfg)
        run_id = cfg["metadata"]["surya_run_id"]
    msgs = tool_messages(out)
    assert msgs and msgs[0].name == f"{SERVER}__read_metrics" and msgs[0].status != "error", msgs
    assert run_state(admin, run_id) == "TASK_STATE_COMPLETED"


def test_destructive_tool_pauses_until_a_person_approves(gov: Governed, approver: Surya, admin: Surya) -> None:
    graph = agent(gov)
    with gov.run(goal="fix checkout") as cfg:
        out = graph.invoke({"messages": [("user", "checkout is slow; restart it")]}, cfg)
        pause = out["__interrupt__"][0].value
        assert pause["type"] == APPROVAL_REQUIRED and pause["tool"] == f"{SERVER}/restart_service", pause
        run_id = pause["run_id"]
        approver.rest("POST", f"/v1/approvals/{pause['approval_id']}/decision", {"approve": True, "reason": "sdk test"})
        out = graph.invoke(Command(resume=True), cfg)
    msgs = tool_messages(out)
    assert msgs and msgs[-1].name == f"{SERVER}__restart_service" and msgs[-1].status != "error", msgs
    assert run_state(admin, run_id) == "TASK_STATE_COMPLETED"


def test_rejected_approval_is_a_tool_error_the_model_sees(gov: Governed, approver: Surya) -> None:
    graph = agent(gov)
    with gov.run(goal="fix checkout") as cfg:
        pause = graph.invoke({"messages": [("user", "restart checkout")]}, cfg)["__interrupt__"][0].value
        approver.rest("POST", f"/v1/approvals/{pause['approval_id']}/decision", {"approve": False, "reason": "no"})
        out = graph.invoke(Command(resume=True), cfg)
    msgs = tool_messages(out)
    assert msgs and msgs[-1].status == "error" and "rejected" in str(msgs[-1].content).lower(), msgs


def test_halt_is_final_in_both_gateways(surya: Surya, admin: Surya) -> None:
    with surya.run(goal="halt me") as run:
        with pytest.raises(ApprovalRequired):
            run.call_tool(f"{SERVER}/restart_service", {"service": "checkout"})
        admin.rest("POST", f"/v1/halts/runs/{run.id}", {"reason": "sdk test"})
        deadline = time.monotonic() + 5
        while True:
            try:
                run.call_tool(f"{SERVER}/read_metrics", {"service": "checkout"})
            except RunHalted as e:
                assert e.scope == "run"
                break
            assert time.monotonic() < deadline, "the halt did not reach surya-agentgw within 5 s"
            time.sleep(0.1)
        with pytest.raises(RunHalted):
            run.chat(model=MODEL, messages=[{"role": "user", "content": "hello"}])
    assert run_state(admin, run.id) == "TASK_STATE_HALTED"


def test_finished_run_is_refused(surya: Surya, admin: Surya) -> None:
    with surya.run(goal="chat") as run:
        reply = run.chat(model=MODEL, messages=[{"role": "user", "content": "say hello"}])
        assert reply["choices"][0]["message"]["role"] == "assistant"
    assert run_state(admin, run.id) == "TASK_STATE_COMPLETED"
    with pytest.raises(Forbidden):
        run.call_tool(f"{SERVER}/read_metrics", {"service": "checkout"})


def test_bad_token_is_refused_by_both_gateways(agent_name: str) -> None:
    bad = client("not-a-token", agent_name)
    with pytest.raises(Unauthenticated):
        bad.start_run()
    from surya_sdk import Run

    with pytest.raises(Unauthenticated):
        Run(bad, "00000000-0000-0000-0000-000000000000", agent_name).chat(
            model=MODEL, messages=[{"role": "user", "content": "x"}]
        )


def test_launch_token_proves_the_launcher_and_is_no_login(surya: Surya, approver: Surya) -> None:
    launch = env("SURYA_TEST_LAUNCH_TOKEN")
    with surya.run(goal="look", launch="person", launched_by=launch) as run:
        assert run.id
    with pytest.raises(Forbidden, match="launch_audience"):
        surya.start_run(launch="person", launched_by=approver.token())
    with pytest.raises(Unauthenticated):
        client(launch).rest("GET", "/v1/approvals")
