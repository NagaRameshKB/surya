//go:build dast

package dast

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// Header injection through a mirrored tool argument (docs/design/compatibility-suite.md, G3):
// whatever an argument holds, it arrives as one inert Mcp-Param header that matches the body.
func TestMirroredArgumentCannotInjectHeaders(t *testing.T) {
	at := startAgent(t)
	op := at.tok("acme", "alice", "developer")
	for _, v := range []string{
		"x\r\nAuthorization: Bearer stolen", "x\nMcp-Name: restart_service", "\x00\x7f", " x ", "Ünïcode", "=?base64?eA==?=",
	} {
		arg, _ := json.Marshal(map[string]string{"service": v})
		r := at.mcp(op, "read_metrics", "read_metrics", string(arg), nil)
		at.up.mu.Lock()
		h := at.up.last
		at.up.mu.Unlock()
		if r.status != 200 || h == nil {
			t.Fatalf("%q: %d %s", v, r.status, r.body)
		}
		enc, ok := strings.CutPrefix(h.Get("Mcp-Param-Service"), "=?base64?")
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(enc, "?="))
		if !ok || err != nil || string(dec) != v {
			t.Errorf("%q arrived as %q", v, h.Get("Mcp-Param-Service"))
		}
		if strings.Contains(h.Get("Authorization"), "stolen") || h.Get("Mcp-Name") != "read_metrics" || len(h.Values("Mcp-Param-Service")) != 1 {
			t.Errorf("%q injected headers: %v", v, h)
		}
	}
	at.up.mu.Lock()
	at.up.last = nil
	at.up.mu.Unlock()
	raw := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_metrics","arguments":{"service":"real"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	at.send("POST", "/mcp/demo-ops", op, "application/json", raw, map[string]string{
		"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "read_metrics", "Mcp-Param-Service": "forged",
	})
	if at.up.last == nil || at.up.last.Get("Mcp-Param-Service") != "real" {
		t.Fatalf("a client's own Mcp-Param header was forwarded: %v", at.up.last)
	}
}
