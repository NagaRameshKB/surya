package mcpgw

import (
	"context"

	"github.com/NagaRameshKB/surya/internal/registry/tools"
)

// Endpoints is satisfied by *envmgr.Profiles: whether the caller's environment allows a tool
// server URL now (mcp_endpoints). The release checks the same list, but it may have been
// narrowed since (docs/design/mcp-server-requests.md, F5).
type Endpoints interface {
	AllowsServer(ctx context.Context, server string) (bool, error)
}

// reachable refuses a tool whose server URL the environment no longer allows, or that is not
// the URL the operator tied to the server's name. Without a list nothing is reachable.
func (g *Gateway) reachable(ctx context.Context, t tools.Tool) *rpcError {
	if g.Endpoints == nil {
		return rpcErr(codeUnavailable, "server allowlist unavailable", nil)
	}
	ok, err := g.Endpoints.AllowsServer(ctx, t.ServerURL)
	if err != nil {
		g.log().Error("server allowlist lookup failed", "tool", t.Name, "err", err.Error())
		return rpcErr(codeUnavailable, "server allowlist unavailable", nil)
	}
	if want := g.URLs[t.Server]; !ok || (want != "" && want != t.ServerURL) {
		g.log().Warn("tool refused: server URL not allowed", "tool", t.Name, "server_url", t.ServerURL)
		return rpcErr(codeForbidden, "the tool's server is not allowed in this environment", nil)
	}
	return nil
}
