"""Run: model and tool calls inside one client run (docs/design/client-adapters.md, G1 to G3)."""

from __future__ import annotations

import json
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from . import mcp
from .errors import (
    ApprovalExpired,
    ApprovalPending,
    ApprovalRejected,
    ApprovalRequired,
    RunHalted,
    SuryaError,
    SystemPromptNotAllowed,
    from_http,
)

if TYPE_CHECKING:
    from .client import Surya

MAX_WAIT = 30  # seconds the gateway holds one approval status request (G3)
RUN_HEADER = "X-Surya-Run-Id"
AGENT_HEADER = "X-Surya-Agent"


@dataclass(frozen=True)
class OpenAIConfig:
    """What an OpenAI-compatible client needs to call surya-gw inside this run."""

    base_url: str
    api_key: str
    default_headers: dict[str, str] = field(default_factory=dict)


class Run:
    """One registered client run. Every call names the run, so run halts, budgets and approvals
    reach it. After a RunHalted error the run refuses every call locally: a halt is final."""

    def __init__(
        self,
        client: Surya,
        run_id: str,
        agent: str,
        state: str = "",
        started_at: str = "",
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.client, self.id, self.agent = client, run_id, agent
        self.state, self.started_at = state, started_at
        self.halted: RunHalted | None = None
        self._sleep, self._clock = sleep, clock

    def _live(self) -> None:
        if self.halted is not None:
            raise self.halted

    def _halt(self, err: SuryaError) -> SuryaError:
        if isinstance(err, RunHalted):
            self.halted = err
        return err

    def _mcp(self, server: str, method: str, tool: str = "", **kw: Any) -> dict[str, Any]:
        self._live()
        rid, headers, body = mcp.request(method, self.id, name=tool, **kw)
        url = f"{self.client.agentgw_url}/mcp/{urllib.parse.quote(server, safe='')}"
        resp = self.client.send("POST", url, body, headers)
        if resp.status != 200 and not resp.body.startswith(b"{"):
            raise self._halt(from_http(resp.status, resp.body))
        try:
            return mcp.result(rid, resp.body, f"{server}/{tool}" if tool else "")
        except SuryaError as err:
            raise self._halt(err) from None

    def list_tools(self, server: str) -> list[mcp.Tool]:
        """The governed tools of server that this caller may use (MCP tools/list)."""
        if not mcp.SERVER_RE.match(server):
            raise ValueError(f"invalid server name {server!r}")
        return mcp.tools(server, self._mcp(server, "tools/list"))

    def call_tool(
        self, name: str, arguments: dict[str, Any] | None = None, *, approval_id: str | None = None
    ) -> mcp.ToolResult:
        """Calls server/tool. A gated call raises ApprovalRequired; once a person approved it,
        call again with the same arguments and approval_id (see wait_for_approval)."""
        server, tool = mcp.split_name(name)
        res = self._mcp(server, "tools/call", tool, arguments=arguments or {}, approval_id=approval_id)
        return mcp.tool_result(res)

    def approval_status(self, approval_id: str, wait: int = 0) -> dict[str, Any]:
        """{"status", "expires_at"} of an approval this caller asked for (G3)."""
        self._live()
        path = (
            f"/v1/runs/{urllib.parse.quote(self.id, safe='')}/approvals/"
            f"{urllib.parse.quote(approval_id, safe='')}?wait={max(0, min(wait, MAX_WAIT))}"
        )
        try:
            return self.client.rest("GET", path, timeout=self.client.timeout + MAX_WAIT)
        except SuryaError as err:
            raise self._halt(err) from None

    def wait_for_approval(self, approval: ApprovalRequired | str, timeout: float = 600.0) -> str:
        """Waits until a person decides. Returns the approval id to retry with once approved;
        raises ApprovalRejected, ApprovalExpired, or ApprovalPending after timeout seconds."""
        aid = approval.approval_id if isinstance(approval, ApprovalRequired) else approval
        deadline = self._clock() + timeout
        while True:
            left, asked = deadline - self._clock(), self._clock()
            st = self.approval_status(aid, int(min(MAX_WAIT, max(left, 0))))
            status = st.get("status")
            if isinstance(approval, ApprovalRequired) and isinstance(st.get("expires_at"), str):
                approval.expires_at = st["expires_at"]
            if status == "approved":
                return aid
            if status == "rejected":
                raise ApprovalRejected(f"approval {aid} was rejected")
            if status == "expired":
                raise ApprovalExpired(f"approval {aid} expired")
            if status != "pending":
                raise SuryaError(f"approval {aid} is {status!r}")  # consumed, or unknown (P5)
            if self._clock() >= deadline:
                raise ApprovalPending(f"approval {aid} still pending after {timeout:.0f} s")
            if self._clock() - asked < 1:  # answered at once: do not spin
                self._sleep(min(1.0, max(deadline - self._clock(), 0)))

    def chat(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """A chat completion through surya-gw (OpenAI-compatible, not streamed). The system prompt
        is the agent's signed one: a system message raises SystemPromptNotAllowed (invariant 4)."""
        self._live()
        if any(isinstance(m, dict) and m.get("role") in ("system", "developer") for m in messages):
            raise SystemPromptNotAllowed("system prompts come from the agent's signed domain pack, not the client")
        if extra.get("stream"):
            raise ValueError("chat() does not stream; use openai_config() with an OpenAI client")
        body: dict[str, Any] = {"model": model, "messages": messages} | extra
        if tools:
            body["tools"] = tools
        if tool_choice is not None:
            body["tool_choice"] = tool_choice
        resp = self.client.send(
            "POST",
            self.client.gw_url + "/v1/chat/completions",
            json.dumps(body, separators=(",", ":")).encode(),
            {"Content-Type": "application/json", "Accept": "application/json"} | self.headers(),
        )
        if resp.status != 200:
            raise self._halt(from_http(resp.status, resp.body))
        try:
            doc = json.loads(resp.body)
        except (ValueError, UnicodeDecodeError) as err:
            raise SuryaError("surya-gw's answer is not JSON") from err
        if not isinstance(doc, dict) or not isinstance(doc.get("choices"), list):
            raise SuryaError("surya-gw's answer is not a chat completion")
        return doc

    def headers(self) -> dict[str, str]:
        """The headers that put a model call in this run."""
        h = {RUN_HEADER: self.id}
        if self.agent:
            h[AGENT_HEADER] = self.agent
        return h

    def openai_config(self) -> OpenAIConfig:
        """Base URL, key and headers for any OpenAI-compatible client (e.g. langchain-openai).
        The key is the current token: build a new client when it expires."""
        self._live()
        return OpenAIConfig(self.client.gw_url + "/v1", self.client.token(), self.headers())

    def finish(self, outcome: str = "completed") -> None:
        """Ends the run as completed or failed (POST /v1/runs/{id}/finish)."""
        if outcome not in ("completed", "failed"):
            raise ValueError("outcome is completed or failed")
        self._live()
        try:
            self.client.rest("POST", f"/v1/runs/{urllib.parse.quote(self.id, safe='')}/finish", {"outcome": outcome})
        except SuryaError as err:
            raise self._halt(err) from None
        self.state = "TASK_STATE_" + outcome.upper()
