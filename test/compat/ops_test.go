//go:build compat

package compat

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

var restartSchema = map[string]any{
	"type": "object", "additionalProperties": false, "required": []string{"service"},
	"properties": map[string]any{"service": map[string]any{"type": "string", "description": "Name of the service"}},
}

// opsServer is our own small MCP server with the write tool that the models call. The provider
// job must not run third-party code: it holds the provider keys.
type opsServer struct {
	*httptest.Server
	n atomic.Int64
}

func newOpsServer(t *testing.T) *opsServer {
	t.Helper()
	o := &opsServer{}
	o.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Method != "tools/call" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		o.n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"resultType":"complete","content":[{"type":"text","text":"restarted, healthy"}]}}`, req.ID)
	}))
	t.Cleanup(o.Close)
	return o
}

func (o *opsServer) restarts() int { return int(o.n.Load()) }

func (o *opsServer) manifest() map[string]any {
	return map[string]any{
		"apiVersion": "surya.dev/v1", "kind": "ToolManifest", "name": "compat-ops/restart_service", "server": o.URL + "/mcp",
		"description": "Restarts one service", "access_mode": "write", "destructive": false, "requires_hitl": true,
		"input_schema": restartSchema,
	}
}
