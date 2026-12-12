// Package mcpgw terminates MCP 2026-07-28 (Streamable HTTP, stateless) for agents and
// forwards governed tool calls to upstream MCP servers. Tool risk comes only from the signed
// registry; gated calls need a consumed human approval; every call is audited before it is
// forwarded with a task-scoped credential lease; tool output is returned tagged as untrusted
// data and never as instructions (invariants 5, 7, 10). (M3)
package mcpgw
