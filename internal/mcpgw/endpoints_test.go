package mcpgw_test

import (
	"context"
	"errors"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/regtest"
)

type brokenEndpoints struct{}

func (brokenEndpoints) AllowsServer(context.Context, string) (bool, error) {
	return false, errors.New("database down")
}

// Removing a server's URL from the environment stops the calls to its released tools, before a
// credential is leased or a person is asked.
func TestRemovedServerURLStopsCalls(t *testing.T) {
	f := newFx(t)
	op := f.ctx("dev", "alice", "pwd", "operator")
	if o := f.send(op, "demo-ops", "tools/call", "read_metrics", args("a"), nil); o.code() != 0 {
		t.Fatalf("allowed server: %+v", o.Error)
	}
	calls, issued := f.up.calls, f.backend.issued
	regtest.RemoveServer(t, op, f.db.App, f.url)
	for _, tool := range []string{"read_metrics", "restart_service"} { // the second one is gated
		if o := f.send(op, "demo-ops", "tools/call", tool, args("a"), nil); o.code() != -32012 {
			t.Errorf("%s on a removed server: %+v", tool, o)
		}
	}
	o := f.send(op, "demo-ops", "tools/list", "", nil, nil)
	if ts, _ := o.Result["tools"].([]any); o.code() != 0 || len(ts) != 0 {
		t.Errorf("a removed server's tools are still listed: %+v", o)
	}
	if f.up.calls != calls || f.backend.issued != issued {
		t.Errorf("the removed server was contacted: calls %d->%d, leases %d->%d", calls, f.up.calls, issued, f.backend.issued)
	}
	if o := f.send(f.ctx("prod", "alice", "mfa", "operator"), "demo-ops", "tools/call", "read_metrics", args("a"), nil); o.code() != 0 {
		t.Errorf("prod has its own list: %+v", o.Error)
	}
	regtest.AllowServer(t, op, f.db.App, f.url)
	if o := f.send(op, "demo-ops", "tools/call", "read_metrics", args("a"), nil); o.code() != 0 {
		t.Errorf("allowed again: %+v", o.Error)
	}
}

func TestServerURLFixedByTheOperator(t *testing.T) {
	f := newFx(t)
	op := f.ctx("dev", "alice", "pwd", "operator")
	f.gw.URLs = map[string]string{"demo-ops": f.url}
	if o := f.send(op, "demo-ops", "tools/call", "read_metrics", args("a"), nil); o.code() != 0 {
		t.Fatalf("the fixed URL: %+v", o.Error)
	}
	f.gw.URLs = map[string]string{"demo-ops": "https://mcp.demo-ops.internal/mcp"}
	if o := f.send(op, "demo-ops", "tools/call", "read_metrics", args("a"), nil); o.code() != -32012 {
		t.Fatalf("another URL under the server's name: %+v", o)
	}
}

func TestUnknownAllowlistRefuses(t *testing.T) {
	f := newFx(t)
	op := f.ctx("dev", "alice", "pwd", "operator")
	f.gw.Endpoints = brokenEndpoints{}
	call := f.send(op, "demo-ops", "tools/call", "read_metrics", args("a"), nil)
	list := f.send(op, "demo-ops", "tools/list", "", nil, nil)
	f.gw.Endpoints = nil
	unset := f.send(op, "demo-ops", "tools/call", "read_metrics", args("a"), nil)
	for name, o := range map[string]rpcOut{"call": call, "list": list, "no allowlist": unset} {
		if o.code() != -32013 {
			t.Errorf("%s: %+v", name, o)
		}
	}
	if f.up.calls != 0 {
		t.Error("the server was contacted")
	}
}
