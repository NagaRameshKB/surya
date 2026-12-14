package mcpgw_test

import (
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/mcpgw"
)

func TestProtocolValidation(t *testing.T) {
	f := newFx(t)
	dev := f.ctx("dev", "alice", "pwd", "operator")
	if o := f.send(dev, "demo-ops", "server/discover", "", nil, nil); o.code() != 0 || o.Result["cacheScope"] != "private" ||
		o.Result["resultType"] != "complete" || o.Result["supportedVersions"].([]any)[0] != mcpgw.Version {
		t.Fatalf("discover %+v", o)
	}
	cases := []struct {
		name   string
		o      rpcOut
		status int
		code   int
	}{
		{"method header", f.send(dev, "demo-ops", "tools/list", "", nil, map[string]string{"Mcp-Method": "tools/call"}), 400, -32020},
		{"name header", f.send(dev, "demo-ops", "tools/call", "read_metrics", nil, map[string]string{"Mcp-Name": "restart_service"}), 400, -32020},
		{"version header missing", f.send(dev, "demo-ops", "tools/list", "", nil, map[string]string{"MCP-Protocol-Version": ""}), 400, -32020},
		{"version header differs", f.send(dev, "demo-ops", "tools/list", "", nil, map[string]string{"MCP-Protocol-Version": "2025-11-25"}), 400, -32020},
		{"old version", f.send(dev, "demo-ops", "tools/list", "", map[string]any{"_meta.io.modelcontextprotocol/protocolVersion": "2025-11-25"},
			map[string]string{"MCP-Protocol-Version": "2025-11-25"}), 400, -32022},
		{"no capabilities", f.raw(dev, "demo-ops", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, "tools/list", "", nil), 200, -32602},
		{"unknown method", f.send(dev, "demo-ops", "resources/list", "", nil, nil), 404, -32601},
		{"parse", f.raw(dev, "demo-ops", `{`, "x", "", nil), 400, -32700},
		{"no id", f.raw(dev, "demo-ops", `{"jsonrpc":"2.0","method":"tools/list"}`, "tools/list", "", nil), 400, -32600},
		{"null id", f.raw(dev, "demo-ops", `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`, "tools/list", "", nil), 400, -32600},
		{"bad params", f.raw(dev, "demo-ops", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":[1]}`, "tools/list", "", nil), 200, -32602},
		{"bad server", f.send(dev, "Demo_Ops", "tools/list", "", nil, nil), 200, -32602},
	}
	for _, c := range cases {
		if c.o.status != c.status || c.o.code() != c.code {
			t.Errorf("%s: status %d code %d, want %d %d", c.name, c.o.status, c.o.code(), c.status, c.code)
		}
	}
	if o := cases[4].o; o.Error.Data["requested"] != "2025-11-25" {
		t.Fatalf("version data %+v", o.Error)
	}
}

func TestToolsListIsTheRegistryView(t *testing.T) {
	f := newFx(t)
	o := f.send(f.ctx("dev", "alice", "pwd", "developer"), "demo-ops", "tools/list", "", nil, nil)
	if o.code() != 0 || o.Result["cacheScope"] != "private" {
		t.Fatalf("%+v", o)
	}
	ts := o.Result["tools"].([]any)
	if len(ts) != 2 {
		t.Fatalf("tools %v", ts)
	}
	w := ts[1].(map[string]any)
	ann := w["annotations"].(map[string]any)
	if w["name"] != "restart_service" || ann["readOnlyHint"] != false || ann["destructiveHint"] != true {
		t.Fatalf("write tool %v", w)
	}
	for _, x := range ts {
		if strings.Contains(x.(map[string]any)["name"].(string), "unregistered") {
			t.Fatal("unregistered upstream tool exposed")
		}
	}
	// A viewer may not list tools (and so may not make the gateway lease a credential for
	// the drift check) (L2).
	calls := f.up.calls
	if o := f.send(f.ctx("dev", "vic", "mfa", "viewer"), "demo-ops", "tools/list", "", nil, nil); o.code() != -32012 || f.up.calls != calls {
		t.Fatalf("viewer listed tools: %+v", o.Error)
	}
}
