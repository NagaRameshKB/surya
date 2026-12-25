"""surya-sdk: run agents outside SURYA under its governance (docs/design/client-adapters.md).

    from surya_sdk import Surya

    surya = Surya.from_env()
    with surya.run(agent="ops-assistant") as run:
        tools = run.list_tools("demo-ops")
        out = run.call_tool("demo-ops/read_metrics", {"service": "api"})

Every rule is enforced by the gateways; this package only carries context and maps answers to
the exceptions below.
"""

from ._http import Request, Response, Transport, UrllibTransport
from .aio import AsyncRun, AsyncSurya
from .client import LAUNCHED_BY_HEADER, Surya
from .errors import (
    ApprovalExpired,
    ApprovalPending,
    ApprovalRejected,
    ApprovalRequired,
    BudgetExhausted,
    Forbidden,
    NotFound,
    RunHalted,
    SuryaError,
    SystemPromptNotAllowed,
    Throttled,
    Unauthenticated,
    Unavailable,
    UpstreamFailed,
)
from .mcp import Tool, ToolResult
from .run import AGENT_HEADER, RUN_HEADER, OpenAIConfig, Run
from .tokens import CallableToken, ClientCredentials, StaticToken, TokenProvider

__version__ = "0.1.0"

__all__ = [
    "AGENT_HEADER",
    "LAUNCHED_BY_HEADER",
    "RUN_HEADER",
    "ApprovalExpired",
    "ApprovalPending",
    "ApprovalRejected",
    "ApprovalRequired",
    "AsyncRun",
    "AsyncSurya",
    "BudgetExhausted",
    "CallableToken",
    "ClientCredentials",
    "Forbidden",
    "NotFound",
    "OpenAIConfig",
    "Request",
    "Response",
    "Run",
    "RunHalted",
    "StaticToken",
    "Surya",
    "SuryaError",
    "SystemPromptNotAllowed",
    "Throttled",
    "TokenProvider",
    "Tool",
    "ToolResult",
    "Transport",
    "Unauthenticated",
    "Unavailable",
    "UpstreamFailed",
    "UrllibTransport",
]
