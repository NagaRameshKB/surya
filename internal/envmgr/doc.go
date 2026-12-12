// Package envmgr manages org-defined lifecycle environments (dev, testing, custom, prod): each
// has its own policy profile, secret backend, MCP endpoint allowlist, FinOps budget and
// promotion gate (M5-design §3). Configuration is applied from environment.v1 documents.
package envmgr
