"""A small MCP 2026-07-28 client for surya-agentgw: tools/list and tools/call, nothing else
(decision D2). The gateway serves the signed registry's view of each tool; tool output comes
back as data marked untrusted and is never turned into instructions (invariant 10)."""

from __future__ import annotations

import itertools
import json
import re
from dataclasses import dataclass, field
from typing import Any

from .errors import SuryaError, from_mcp

VERSION = "2026-07-28"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_RUN = "dev.surya/runId"
META_APPROVAL = "dev.surya/approvalId"

SERVER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_ids = itertools.count(1)


@dataclass(frozen=True)
class Tool:
    """A governed tool as the registry describes it. Risk comes from the signed registry, not
    from the upstream server (invariant 5)."""

    server: str
    name: str
    description: str
    input_schema: dict[str, Any]
    read_only: bool
    destructive: bool

    @property
    def full_name(self) -> str:
        return f"{self.server}/{self.name}"


@dataclass(frozen=True)
class ToolResult:
    """What a tool returned. trust is always "tool_output": pass it to a model as data only."""

    content: list[dict[str, Any]] = field(default_factory=list)
    structured: Any = None
    is_error: bool = False
    trust: str = "tool_output"

    @property
    def text(self) -> str:
        """The text items of content, one per line."""
        return "\n".join(str(c.get("text", "")) for c in self.content if c.get("type") == "text")


def split_name(name: str) -> tuple[str, str]:
    """("server", "tool") from "server/tool"."""
    server, sep, tool = name.partition("/")
    if not sep or not tool or not SERVER_RE.match(server):
        raise ValueError(f"tool names are server/tool: {name!r}")
    return server, tool


def canonical(doc: dict[str, Any]) -> bytes:
    """One encoding of a request, so a retry with an approval id sends the arguments that were approved."""
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def request(
    method: str, run_id: str, *, name: str = "", arguments: dict[str, Any] | None = None, approval_id: str | None = None
) -> tuple[int, dict[str, str], bytes]:
    """The JSON-RPC id, headers and body of one MCP request."""
    meta: dict[str, Any] = {META_VERSION: VERSION, META_CAPABILITIES: {}}
    if run_id:
        meta[META_RUN] = run_id
    if approval_id:
        meta[META_APPROVAL] = approval_id
    params: dict[str, Any] = {"_meta": meta}
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Mcp-Method": method,
        "MCP-Protocol-Version": VERSION,
    }
    if method == "tools/call":
        params["name"] = name
        headers["Mcp-Name"] = name
    if arguments is not None:
        params["arguments"] = arguments
    rid = next(_ids)
    doc = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
    return rid, headers, canonical(doc)


def result(rid: int, body: bytes, tool: str = "") -> dict[str, Any]:
    """The result object of a JSON-RPC answer, or the exception its error maps to."""
    try:
        doc = json.loads(body)
    except (ValueError, UnicodeDecodeError) as e:
        raise SuryaError("the gateway's answer is not JSON-RPC") from e
    if not isinstance(doc, dict) or doc.get("jsonrpc") != "2.0":
        raise SuryaError("the gateway's answer is not JSON-RPC")
    if doc.get("error") is not None:
        raise from_mcp(doc["error"], tool)
    if doc.get("id") != rid or not isinstance(doc.get("result"), dict):
        raise SuryaError("the gateway's answer does not match the request")
    res: dict[str, Any] = doc["result"]
    if res.get("resultType", "complete") != "complete":
        raise SuryaError(f"unsupported result type {res.get('resultType')!r}")
    return res


def tools(server: str, res: dict[str, Any]) -> list[Tool]:
    out = []
    for t in res.get("tools") or []:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str):
            raise SuryaError("malformed tools/list answer")
        ann, schema = t.get("annotations"), t.get("inputSchema")
        ann = ann if isinstance(ann, dict) else {}
        schema = schema if isinstance(schema, dict) else {"type": "object"}
        out.append(
            Tool(
                server,
                t["name"],
                str(t.get("description") or ""),
                schema,
                ann.get("readOnlyHint") is True,
                ann.get("destructiveHint") is not False,
            )
        )
    return out


def tool_result(res: dict[str, Any]) -> ToolResult:
    content = res.get("content")
    if not isinstance(content, list) or not all(isinstance(c, dict) for c in content):
        raise SuryaError("malformed tools/call answer")
    return ToolResult(content, res.get("structuredContent"), res.get("isError") is True)
