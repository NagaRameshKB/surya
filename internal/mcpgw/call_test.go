package mcpgw_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/regtest"
)

func args(s string) map[string]any { return map[string]any{"arguments": map[string]any{"service": s}} }

func TestReadCallForwardedWithLeaseAndTainted(t *testing.T) {
	f := newFx(t)
	dev := f.ctx("dev", "alice", "pwd", "developer")
	o := f.send(dev, "demo-ops", "tools/call", "read_metrics", map[string]any{"arguments": map[string]any{"service": "checkout", "minutes": 5}}, nil)
	if o.code() != 0 {
		t.Fatalf("%+v", o.Error)
	}
	meta := o.Result["_meta"].(map[string]any)
	if meta["dev.surya/trust"] != "tool_output" || o.Result["resultType"] != "complete" || o.Result["isError"] != false {
		t.Fatalf("result %+v", o.Result)
	}
	if o.Result["structuredContent"].(map[string]any)["cpu"] != 93.0 {
		t.Fatalf("structured %v", o.Result)
	}
	if f.up.calls != 1 || f.up.lastAuth != "Bearer leased-token" || f.up.lastName != "read_metrics" ||
		f.up.lastArgs != `{"minutes":5,"service":"checkout"}` {
		t.Fatalf("upstream saw %+v", f.up)
	}
	if f.backend.issued != 1 || f.backend.revoked != 1 {
		t.Fatalf("lease issued=%d revoked=%d", f.backend.issued, f.backend.revoked)
	}
	// tool.call is audited before the upstream call; tool.result after it.
	if got := strings.Join(f.aud.order, ","); got != "tool.call@0,tool.result@1" {
		t.Fatalf("audit order %s", got)
	}
	f.up.mode = "sse"
	if o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("cart"), nil); o.code() != 0 {
		t.Fatalf("sse %+v", o.Error)
	}
}

func TestCallRefusals(t *testing.T) {
	f := newFx(t)
	dev := f.ctx("dev", "alice", "pwd", "developer")
	cases := map[string]struct {
		ctx  context.Context
		name string
		x    map[string]any
		code int
	}{
		"unknown tool":     {dev, "drop_db", args("a"), -32602},
		"bad args":         {dev, "read_metrics", map[string]any{"arguments": map[string]any{"minutes": 500}}, -32602},
		"args not object":  {dev, "read_metrics", map[string]any{"arguments": []int{1}}, -32602},
		"viewer":           {f.ctx("dev", "vic", "pwd", "viewer"), "read_metrics", args("a"), -32012},
		"developer writes": {dev, "restart_service", args("a"), -32012},
		"no principal":     {context.Background(), "read_metrics", args("a"), -32012},
	}
	for n, c := range cases {
		if o := f.send(c.ctx, "demo-ops", "tools/call", c.name, c.x, nil); o.code() != c.code {
			t.Errorf("%s: code %d want %d", n, o.code(), c.code)
		}
	}
	f.gw.Backends = map[string]string{}
	if o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("a"), nil); o.code() != -32013 {
		t.Errorf("no backend: %d", o.code())
	}
	f.gw.Backends = map[string]string{"demo-ops": "missing-backend"}
	if o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("a"), nil); o.code() != -32013 {
		t.Errorf("lease failure: %d", o.code())
	}
	if f.up.calls != 0 {
		t.Fatalf("upstream called %d times", f.up.calls)
	}
}

func TestAuditFailureBlocksForwarding(t *testing.T) {
	f := newFx(t)
	f.aud.failOn = "tool.call"
	if o := f.send(f.ctx("dev", "alice", "pwd", "developer"), "demo-ops", "tools/call", "read_metrics", args("a"), nil); o.code() != -32013 {
		t.Fatalf("code %d", o.code())
	}
	if f.up.calls != 0 || f.backend.issued != 0 {
		t.Fatal("forwarded without an audit record")
	}
}

func TestUpstreamFailures(t *testing.T) {
	for _, mode := range []string{"500", "rpcerr", "huge", "input", "garbage"} {
		f := newFx(t)
		f.up.mode = mode
		o := f.send(f.ctx("dev", "alice", "pwd", "developer"), "demo-ops", "tools/call", "read_metrics", args("a"), nil)
		if o.code() != -32011 || f.backend.revoked != 1 {
			t.Errorf("%s: code %d revoked %d", mode, o.code(), f.backend.revoked)
		}
		if !strings.HasPrefix(strings.Join(f.aud.order, ","), "tool.call@0,tool.result@1") {
			t.Errorf("%s: audit %v", mode, f.aud.order)
		}
	}
}

// annotate re-registers read_metrics in dev with its service argument mirrored to a header.
func (f *fx) annotate() {
	f.t.Helper()
	regtest.Register(f.t, f.ctx("dev", "publisher", "pwd", "tenant_admin"), f.reg, f.priv, "read-metrics", func(m map[string]any) {
		m["server"] = f.url
		m["input_schema"].(map[string]any)["properties"].(map[string]any)["service"].(map[string]any)["x-mcp-header"] = "Service"
	})
}

func TestAnnotatedArgumentIsMirroredIntoAHeader(t *testing.T) {
	f := newFx(t)
	dev := f.ctx("dev", "alice", "pwd", "developer")
	forged := map[string]string{"Mcp-Param-Service": "forged", "Mcp-Param-Other": "forged"}
	if o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("checkout"), forged); o.code() != 0 || f.up.lastHdr.Get("Mcp-Param-Service") != "" {
		t.Fatalf("header without an annotation: %+v %v", o.Error, f.up.lastHdr)
	}
	f.annotate()
	if o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("checkout"), forged); o.code() != 0 {
		t.Fatalf("%+v", o.Error)
	}
	if h := f.up.lastHdr; h.Get("Mcp-Param-Service") != "checkout" || h.Get("Mcp-Param-Other") != "" {
		t.Fatalf("upstream headers %v", h)
	}
	o := f.send(dev, "demo-ops", "tools/list", "", nil, nil)
	if js, _ := json.Marshal(o.Result); o.code() != 0 || !strings.Contains(string(js), "read_metrics") || strings.Contains(string(js), "x-mcp-header") {
		t.Fatalf("clients are asked for headers the gateway does not read: %s", js)
	}
}
