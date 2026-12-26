"""GovernedChatModel: a LangChain chat model whose every call goes through surya-gw in the run.

It needs only langchain-core: the request is the SDK's own (Run.chat), so model calls and tool
calls share one path, one token and one error table. The system prompt is the agent's signed one
(invariant 4): a SystemMessage raises SystemPromptNotAllowed before anything is sent.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Any

from langchain_core.language_models import BaseChatModel, LanguageModelInput
from langchain_core.messages import AIMessage, BaseMessage, SystemMessage, convert_to_openai_messages
from langchain_core.messages.ai import UsageMetadata
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable
from langchain_core.tools import BaseTool
from langchain_core.utils.function_calling import convert_to_openai_tool
from pydantic import ConfigDict, Field
from surya_sdk import SuryaError, SystemPromptNotAllowed

if TYPE_CHECKING:
    from .governed import Governed

_CHOICES = {"any": "required", "required": "required", "auto": "auto", "none": "none"}


class GovernedChatModel(BaseChatModel):
    """A chat model served by surya-gw for the active run of `governed`."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    governed: Any = Field(exclude=True)
    model: str = "default"
    model_kwargs: dict[str, Any] = Field(default_factory=dict)

    @property
    def _llm_type(self) -> str:
        return "surya"

    @property
    def _identifying_params(self) -> dict[str, Any]:
        return {"model": self.model}

    def bind_tools(
        self,
        tools: Sequence[dict[str, Any] | type | Callable[..., Any] | BaseTool],
        *,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> Runnable[LanguageModelInput, AIMessage]:
        """Offers tools to the model, OpenAI style. A named tool_choice forces that tool."""
        defs = [convert_to_openai_tool(t) for t in tools]
        if tool_choice is not None:
            kwargs["tool_choice"] = _CHOICES.get(tool_choice) or {"type": "function", "function": {"name": tool_choice}}
        return self.bind(tools=defs, **kwargs)

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        **kwargs: Any,
    ) -> ChatResult:
        if any(isinstance(m, SystemMessage) for m in messages):
            raise SystemPromptNotAllowed("the system prompt is the agent's signed one: put it in the domain pack")
        gov: Governed = self.governed
        run = gov.active()
        extra = dict(self.model_kwargs) | kwargs
        if stop:
            extra["stop"] = stop
        tools, choice = extra.pop("tools", None), extra.pop("tool_choice", None)
        doc = run.chat(model=self.model, messages=_openai(messages), tools=tools, tool_choice=choice, **extra)
        return ChatResult(generations=[ChatGeneration(message=_message(doc))])


def _openai(messages: list[BaseMessage]) -> list[dict[str, Any]]:
    out = convert_to_openai_messages(messages)
    return out if isinstance(out, list) else [out]


def _message(doc: dict[str, Any]) -> AIMessage:
    """The AIMessage of a chat completion; tool call arguments that are not JSON objects are kept
    as invalid tool calls, so the agent sees them as errors rather than as calls."""
    try:
        msg = doc["choices"][0]["message"]
    except (KeyError, IndexError, TypeError) as err:
        raise SuryaError("surya-gw answered without a message") from err
    calls, invalid = [], []
    for c in msg.get("tool_calls") or []:
        fn = c.get("function") or {}
        raw = fn.get("arguments") or "{}"
        try:
            args = json.loads(raw)
        except ValueError:
            args = None
        if isinstance(args, dict):
            calls.append({"name": fn.get("name", ""), "args": args, "id": c.get("id"), "type": "tool_call"})
        else:
            invalid.append(
                {
                    "name": fn.get("name"),
                    "args": raw,
                    "id": c.get("id"),
                    "error": "arguments are not a JSON object",
                    "type": "invalid_tool_call",
                }
            )
    usage = doc.get("usage") or {}
    meta = None
    if usage:
        meta = UsageMetadata(
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            total_tokens=int(usage.get("total_tokens", 0)),
        )
    return AIMessage(
        content=msg.get("content") or "",
        tool_calls=calls,
        invalid_tool_calls=invalid,
        usage_metadata=meta,
        response_metadata={"model_name": doc.get("model", ""), "finish_reason": doc["choices"][0].get("finish_reason")},
    )
