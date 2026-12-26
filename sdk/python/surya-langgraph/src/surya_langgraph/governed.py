"""Governed: the entry point of surya-langgraph (docs/design/client-adapters.md, section 8)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from langchain_core.runnables import RunnableConfig
from surya_sdk import Run, Surya

from .chat import GovernedChatModel
from .tools import GovernedTool, tool_name


class NoActiveRun(RuntimeError):
    """A governed model or tool was used outside `with gov.run()` or `gov.attach()`."""


class Governed:
    """Binds a LangGraph agent to SURYA: one active client run at a time per instance.

    gov = Governed.from_env(agent="weather-assistant")
    agent = create_react_agent(gov.chat_model(), gov.tools("weather"), checkpointer=InMemorySaver())
    with gov.run() as cfg:
        agent.invoke({"messages": [("user", "Weather in Pune?")]}, cfg)
    """

    def __init__(self, surya: Surya, *, agent: str | None = None, approval_timeout: float = 600.0) -> None:
        self.surya = surya
        self.agent = agent or surya.agent
        self.approval_timeout = approval_timeout
        self._run: Run | None = None
        # (run id, tool, sha256 of the arguments) -> (approval id, gateway's args_sha256): the
        # approvals asked for and not yet used, so a resumed node asks about the same one. Kept in
        # memory: after a restart (attach), a pending call asks for a new approval.
        self.asked: dict[tuple[str, str, str], tuple[str, str]] = {}

    @classmethod
    def from_env(cls, agent: str | None = None, *, approval_timeout: float = 600.0, **kw: Any) -> Governed:
        return cls(Surya.from_env(**kw), agent=agent, approval_timeout=approval_timeout)

    def active(self) -> Run:
        if self._run is None:
            raise NoActiveRun("use the model and tools inside `with gov.run()` (or gov.attach(run_id))")
        return self._run

    def chat_model(self, model: str = "default", **model_kwargs: Any) -> GovernedChatModel:
        return GovernedChatModel(governed=self, model=model, model_kwargs=model_kwargs)

    def tools(self, server: str) -> list[GovernedTool]:
        """The governed tools of server this agent may use, as LangChain tools named server__tool.
        Names, descriptions and schemas come from the gateway's signed registry view."""
        lister = self._run or Run(self.surya, "", self.agent or "")
        return [
            GovernedTool(
                governed=self,
                tool=t,
                name=tool_name(t),
                description=t.description or t.full_name,
                args_schema=t.input_schema,
            )
            for t in lister.list_tools(server)
        ]

    @contextmanager
    def run(self, **kw: Any) -> Iterator[RunnableConfig]:
        """Registers a client run and yields a RunnableConfig whose thread_id is the run id. Resume
        an interrupted graph inside the same block (or later with attach). The run is finished on
        exit: completed, or failed if the block raised; a halted run is left as the gateway ended it."""
        with self.surya.run(self.agent, **kw) as r, self._using(r):
            yield config(r)

    @contextmanager
    def attach(self, run_id: str) -> Iterator[RunnableConfig]:
        """Goes on with a run registered earlier (e.g. by a process that has since restarted), to
        resume its graph. Nothing is registered or finished; the gateways still check the run."""
        with self._using(Run(self.surya, run_id, self.agent or "")) as r:
            yield config(r)

    @contextmanager
    def _using(self, r: Run) -> Iterator[Run]:
        if self._run is not None:
            raise RuntimeError("this Governed already has an active run; use one Governed per concurrent run")
        self._run = r
        try:
            yield r
        finally:
            self._run = None


def config(r: Run) -> RunnableConfig:
    return {"configurable": {"thread_id": r.id}, "metadata": {"surya_run_id": r.id}}
