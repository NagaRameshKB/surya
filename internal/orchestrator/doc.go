// Package orchestrator runs agents as durable Temporal workflows: plan → validated tool
// steps through the MCP gateway (never directly) → durable HITL wait → draft → Tier-B
// factored Chain-of-Verification → revised answer. All I/O happens in activities; the
// workflow code is deterministic. (M3)
package orchestrator
