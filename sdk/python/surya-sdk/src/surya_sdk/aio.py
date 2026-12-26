"""AsyncSurya: the same client for asyncio code (LangGraph runs graphs both ways).

Each call runs the blocking client in a worker thread, so the event loop never waits on the
network and both clients behave the same, error for error.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from . import mcp
from .client import Surya
from .errors import ApprovalRequired, RunHalted, SuryaError
from .run import OpenAIConfig, Run


class AsyncRun:
    def __init__(self, run: Run) -> None:
        self.sync = run

    @property
    def id(self) -> str:
        return self.sync.id

    @property
    def agent(self) -> str:
        return self.sync.agent

    @property
    def halted(self) -> RunHalted | None:
        return self.sync.halted

    async def list_tools(self, server: str) -> list[mcp.Tool]:
        return await asyncio.to_thread(self.sync.list_tools, server)

    async def call_tool(
        self, name: str, arguments: dict[str, Any] | None = None, *, approval_id: str | None = None
    ) -> mcp.ToolResult:
        return await asyncio.to_thread(self.sync.call_tool, name, arguments, approval_id=approval_id)

    async def wait_for_approval(self, approval: ApprovalRequired | str, timeout: float = 600.0) -> str:
        return await asyncio.to_thread(self.sync.wait_for_approval, approval, timeout)

    async def chat(self, **kw: Any) -> dict[str, Any]:
        return await asyncio.to_thread(lambda: self.sync.chat(**kw))

    async def openai_config(self) -> OpenAIConfig:
        return await asyncio.to_thread(self.sync.openai_config)

    def headers(self) -> dict[str, str]:
        return self.sync.headers()

    async def finish(self, outcome: str = "completed") -> None:
        await asyncio.to_thread(self.sync.finish, outcome)


class AsyncSurya:
    def __init__(self, client: Surya | None = None, **kw: Any) -> None:
        self.sync = client or Surya(**kw)

    @classmethod
    def from_env(cls, **kw: Any) -> AsyncSurya:
        return cls(Surya.from_env(**kw))

    async def start_run(self, agent: str | None = None, **kw: Any) -> AsyncRun:
        return AsyncRun(await asyncio.to_thread(lambda: self.sync.start_run(agent, **kw)))

    @asynccontextmanager
    async def run(self, agent: str | None = None, **kw: Any) -> AsyncIterator[AsyncRun]:
        """Like Surya.run: finished on exit, as failed if the block raised; a halted run is left as is."""
        r = await self.start_run(agent, **kw)
        try:
            yield r
        except RunHalted:
            raise
        except BaseException:
            if r.halted is None:
                with contextlib.suppress(SuryaError):  # the block's own error matters more
                    await r.finish("failed")
            raise
        if r.halted is None:
            await r.finish("completed")
