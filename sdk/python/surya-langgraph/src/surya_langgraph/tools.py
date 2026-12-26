"""GovernedTool: a LangChain tool for one governed MCP tool of surya-agentgw.

A gated call becomes a LangGraph interrupt (the graph pauses for a person) when the graph has a
checkpointer, or a bounded wait when it has none (decision D4). On resume the node runs again,
asks the gateway about the approval it already has for the same call (kept by Governed): whether
it may go on is asked of the gateway (G3), never read from the resume value (P3). A halt is not
turned into a tool message: RunHalted goes on out of the graph (P2).
"""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

from langchain_core.tools import BaseTool, ToolException
from langgraph.config import get_config
from langgraph.types import interrupt
from pydantic import ConfigDict, Field
from surya_sdk import ApprovalExpired, ApprovalRejected, ApprovalRequired, Forbidden, Tool, ToolResult, UpstreamFailed
from surya_sdk.mcp import canonical

if TYPE_CHECKING:
    from .governed import Governed

APPROVAL_REQUIRED = "surya.approval_required"

# Fixed words for the model: a reviewer's reason or a gateway's text never reaches it (P4).
REJECTED = "A person rejected this call. Do not retry it; tell the user."
EXPIRED = "Nobody approved this call in time. Do not retry it now; tell the user."
FORBIDDEN = "SURYA's policy does not permit this call."
UPSTREAM = "The tool server failed. You may tell the user or try something else."

_CHECKPOINTER = "__pregel_checkpointer"
MAX_ROUNDS = 8  # interrupts one node may raise for one call before it gives up


def tool_name(t: Tool) -> str:
    """server__tool: the name the model sees, and the one surya-gw checks against the registry."""
    return f"{t.server}__{t.name}"


def has_checkpointer() -> bool:
    try:
        cfg = get_config()
    except RuntimeError:
        return False
    return cfg.get("configurable", {}).get(_CHECKPOINTER) is not None


class GovernedTool(BaseTool):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    governed: Any = Field(exclude=True)
    tool: Tool = Field(exclude=True)
    handle_tool_error: bool | str | None = True  # ToolException only: fixed words above

    def _run(self, *args: Any, run_manager: Any = None, **kwargs: Any) -> str:
        gov: Governed = self.governed
        run = gov.active()
        arguments = dict(kwargs)
        # The approval this call already asked for, if any: on resume the node runs again, and a
        # decided approval is not asked for again (a rejection stays a rejection).
        key = (run.id, self.tool.full_name, hashlib.sha256(canonical(arguments)).hexdigest())
        approval: str | None = None
        try:
            if key in gov.asked:
                approval = self._decided(*gov.asked[key], key)
            for _ in range(MAX_ROUNDS):
                try:
                    out = _text(run.call_tool(self.tool.full_name, arguments, approval_id=approval))
                    gov.asked.pop(key, None)
                    return out
                except ApprovalRequired as pause:
                    gov.asked[key] = (pause.approval_id, pause.args_sha256)
                    approval = self._decided(pause.approval_id, pause.args_sha256, key)
        except ApprovalRejected as err:
            gov.asked.pop(key, None)
            raise ToolException(REJECTED) from err
        except ApprovalExpired as err:
            gov.asked.pop(key, None)
            raise ToolException(EXPIRED) from err
        except Forbidden as err:
            raise ToolException(FORBIDDEN) from err
        except UpstreamFailed as err:
            raise ToolException(UPSTREAM) from err
        raise ToolException(EXPIRED)

    def _decided(self, approval_id: str, args_sha256: str, key: tuple[str, str, str]) -> str | None:
        """The approval id once a person approved, None if it was already used (ask afresh);
        raises ApprovalRejected/Expired otherwise. With a checkpointer, a pending approval
        interrupts the graph; each resume asks the gateway again (P3)."""
        gov: Governed = self.governed
        run = gov.active()
        if not has_checkpointer():
            return run.wait_for_approval(approval_id, gov.approval_timeout)
        for _ in range(MAX_ROUNDS):
            status = run.approval_status(approval_id).get("status")
            if status == "consumed":
                gov.asked.pop(key, None)
                return None
            if status != "pending":
                return run.wait_for_approval(approval_id, 0)  # approved, or the matching error
            interrupt(
                {
                    "type": APPROVAL_REQUIRED,
                    "approval_id": approval_id,
                    "tool": self.tool.full_name,
                    "args_sha256": args_sha256,
                    "run_id": run.id,
                }
            )  # the resume value is ignored (P3)
        raise ApprovalExpired(f"approval {approval_id} still pending")


def _text(res: ToolResult) -> str:
    """Tool output for the model, as data. Structured content is sent as JSON when there is no text."""
    if res.text:
        out = res.text
    elif res.structured is not None:
        out = json.dumps(res.structured, sort_keys=True)
    else:
        out = json.dumps(res.content, sort_keys=True)
    if res.is_error:
        raise ToolException(out)
    return out
