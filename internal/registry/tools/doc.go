// Package tools is the signed Tool Registry: the only source of a tool's access_mode,
// destructive and requires_hitl flags. MCP server self-annotations never set risk; when they
// (or the input schema) drift from the signed manifest the tool is quarantined. (M3)
package tools
