"""One error table for every SURYA client (docs/design/client-adapters.md, section 5).

Each gateway answer maps to exactly one exception. Anything the table does not know raises
SuryaError (P5): a client never guesses that an unknown answer means success.
"""

from __future__ import annotations

import json
from typing import Any

HALT_SCOPES = ("run", "agent", "platform")


class SuryaError(Exception):
    """A refusal or failure reported by a SURYA gateway, or an answer the SDK cannot read."""

    def __init__(self, message: str, *, code: int | None = None, status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class ApprovalRequired(SuryaError):
    """A gated tool call waits for a person. Retry the same call with approval_id once approved."""

    def __init__(self, approval_id: str, tool: str, args_sha256: str, expires_at: str | None = None) -> None:
        super().__init__(f"{tool} waits for approval {approval_id}", code=-32010)
        self.approval_id = approval_id
        self.tool = tool
        self.args_sha256 = args_sha256
        self.expires_at = expires_at


class ApprovalRejected(SuryaError):
    """A person rejected the call. Tell the model with fixed text, never with the reviewer's words."""


class ApprovalExpired(SuryaError):
    """Nobody decided before the approval expired."""


class ApprovalPending(SuryaError):
    """The approval is still pending after the wait the client allowed."""


class RunHalted(SuryaError):
    """The kill switch stopped the run, its agent or the platform. A halt is final: the run never
    resumes, also after a platform halt is lifted; start a new run (decision D1)."""

    def __init__(self, scope: str, message: str = "halted by the kill switch", **kw: Any) -> None:
        self.scope = scope if scope in HALT_SCOPES else "run"
        super().__init__(f"{message} (scope {self.scope})", **kw)


class Forbidden(SuryaError):
    """Denied by policy, an unknown or foreign run, or a quarantined tool."""


class NotFound(SuryaError):
    """No such resource for this caller."""


class Throttled(SuryaError):
    """Refused by the platform governor. The SDK never retries it on its own."""


class BudgetExhausted(SuryaError):
    """The budget of the environment, agent or run is spent."""


class Unavailable(SuryaError):
    """A governance dependency failed, and the gateway failed closed. Retrying is the app's choice."""


class UpstreamFailed(SuryaError):
    """The model provider or the upstream tool server failed."""


class Unauthenticated(SuryaError):
    """The token was refused, also after one refresh."""


class SystemPromptNotAllowed(SuryaError):
    """System prompts live in the signed domain pack (invariant 4); a client cannot send one."""


_MCP: dict[int, type[SuryaError]] = {
    -32011: UpstreamFailed,
    -32012: Forbidden,
    -32013: Unavailable,
    -32015: Throttled,
}


def from_mcp(error: Any, tool: str = "") -> SuryaError:
    """The exception for a JSON-RPC error object of surya-agentgw."""
    if not isinstance(error, dict) or not isinstance(error.get("code"), int):
        return SuryaError("malformed error from the gateway")
    code: int = error["code"]
    message = str(error.get("message") or "error")
    raw = error.get("data")
    data: dict[str, Any] = raw if isinstance(raw, dict) else {}
    if code == -32010:
        approval, digest = data.get("approvalId"), data.get("argsSha256")
        if isinstance(approval, str) and approval and isinstance(digest, str):
            return ApprovalRequired(approval, tool, digest)
        return SuryaError("approval required without an approval id", code=code)
    if code == -32014:
        return RunHalted(str(data.get("scope", "")), message, code=code)
    return _MCP.get(code, SuryaError)(message, code=code)


def error_body(body: bytes) -> dict[str, Any]:
    """The "error" object of a gateway's JSON error body, or an empty one."""
    try:
        doc = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return {}
    err = doc.get("error") if isinstance(doc, dict) else None
    return err if isinstance(err, dict) else {}


def from_http(status: int, body: bytes) -> SuryaError:
    """The exception for a non-2xx answer of surya-gw or of surya-agentgw's REST routes."""
    err = error_body(body)
    typ, message = str(err.get("type", "")), str(err.get("message") or f"HTTP {status}")
    if typ == "halted":
        return RunHalted(str(err.get("scope", "")), message, status=status)
    if status == 403 and typ == "run_ended":
        return RunHalted("run", message, status=status)
    cls: type[SuryaError] = {
        401: Unauthenticated,
        402: BudgetExhausted,
        403: Forbidden,
        404: NotFound,
        429: Throttled,
        502: UpstreamFailed,
        503: Unavailable,
    }.get(status, SuryaError)
    return cls(message, status=status)
