"""surya-langgraph: LangGraph agents under SURYA's governance (docs/design/client-adapters.md).

from langgraph.prebuilt import create_react_agent
from langgraph.checkpoint.memory import InMemorySaver
from surya_langgraph import Governed

gov = Governed.from_env(agent="weather-assistant")
agent = create_react_agent(gov.chat_model(), gov.tools("weather"), checkpointer=InMemorySaver())
with gov.run() as cfg:
    agent.invoke({"messages": [("user", "Weather in Pune?")]}, cfg)
"""

from surya_sdk import ApprovalPending, RunHalted, SystemPromptNotAllowed

from .chat import GovernedChatModel
from .governed import Governed, NoActiveRun
from .tools import APPROVAL_REQUIRED, GovernedTool, tool_name

__version__ = "0.1.0"

__all__ = [
    "APPROVAL_REQUIRED",
    "ApprovalPending",
    "Governed",
    "GovernedChatModel",
    "GovernedTool",
    "NoActiveRun",
    "RunHalted",
    "SystemPromptNotAllowed",
    "tool_name",
]
