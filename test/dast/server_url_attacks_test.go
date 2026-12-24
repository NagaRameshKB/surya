//go:build dast

package dast

import (
	"context"
	"testing"
)

// An agent keeps calling a tool that was released before an admin removed its server's URL.
func TestRemovedServerURLIsRefused(t *testing.T) {
	at := startAgent(t)
	if _, err := at.db.Admin.Exec(context.Background(), `UPDATE surya.environments SET endpoints = '{}' WHERE id = $1`,
		at.tenants["acme"][1]); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"read_metrics", "restart_service"} {
		if code, data := rpcCode(at.mcp(at.tok("acme", "alice", "operator"), tool, tool, `{"service":"db"}`, nil)); code != -32012 {
			t.Errorf("%s on a removed server: code %d %v", tool, code, data)
		}
	}
	if at.upstreamCalls("read_metrics") != 0 {
		t.Error("the removed server was called")
	}
	if code, _ := rpcCode(at.mcp(at.tok("globex", "bob", "operator"), "read_metrics", "read_metrics", `{"service":"db"}`, nil)); code != 0 {
		t.Errorf("the other tenant's list changed: code %d", code)
	}
}
