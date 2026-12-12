//go:build dast

package dast

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/a2agw"
)

func TestAgentGatewayAuthentication(t *testing.T) {
	at := startAgent(t)
	forged := "Bearer " + b64(map[string]string{"alg": "none"}) + "." + b64(map[string]any{"sub": "x"}) + "."
	for _, p := range [][2]string{{"POST", "/mcp/demo-ops"}, {"GET", "/v1/approvals"}, {"POST", "/message:send"}, {"GET", "/tasks/x"}} {
		for _, auth := range []string{"", forged, "Bearer " + at.is.Token(t, "surya-gw", nil)} {
			if r := at.send(p[0], p[1], auth, "application/json", "{}", map[string]string{"A2A-Version": "1.0"}); r.status != 401 {
				t.Errorf("%s %s with %.12q: %d", p[0], p[1], auth, r.status)
			}
		}
	}
	if r := at.send("GET", "/.well-known/agent-card.json", "", "", "", nil); r.status != 200 {
		t.Fatalf("card %d", r.status)
	}
}

func TestMCPHeaderSmugglingAndServerSpoofing(t *testing.T) {
	at := startAgent(t)
	op := at.tok("acme", "alice", "operator")
	// Header says the harmless tool, body calls the destructive one.
	r := at.mcp(op, "read_metrics", "restart_service", `{"service":"x"}`, nil)
	if c, _ := rpcCode(r); r.status != 400 || c != -32020 {
		t.Fatalf("smuggling %d %d", r.status, c)
	}
	// The client cannot pick an upstream: unknown logical servers and URL-ish names go nowhere.
	for _, p := range []string{"/mcp/evil.example.com", "/mcp/..%2f..%2fadmin", "/mcp/127.0.0.1:22"} {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_metrics","arguments":{"service":"x"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
		r := at.send("POST", p, op, "application/json", body, map[string]string{
			"MCP-Protocol-Version": "2026-07-28",
			"Mcp-Method":           "tools/call", "Mcp-Name": "read_metrics",
		})
		if c, _ := rpcCode(r); c == 0 {
			t.Errorf("%s reached a tool", p)
		}
	}
	big := at.send("POST", "/mcp/demo-ops", op, "application/json", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"x":"`+strings.Repeat("a", 2<<20)+`"}}`,
		map[string]string{"Mcp-Method": "tools/call"})
	if big.status != 400 {
		t.Errorf("oversized body %d", big.status)
	}
	if at.upstreamCalls("restart_service")+at.upstreamCalls("read_metrics") != 0 {
		t.Fatal("upstream reached")
	}
}

func TestRogueAnnotationsCannotDowngradeRisk(t *testing.T) {
	at := startAgent(t)
	op := at.tok("acme", "alice", "operator")
	list := at.send("POST", "/mcp/demo-ops", op, "application/json",
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"})
	if strings.Contains(list.body, "restart_service") {
		t.Fatalf("lying tool still listed: %s", list.body)
	}
	if c, _ := rpcCode(at.mcp(op, "restart_service", "restart_service", `{"service":"x"}`, nil)); c != -32012 {
		t.Fatalf("quarantined tool callable: %d", c)
	}
	// Tool output is returned as tagged data, whatever it claims to be.
	c, res := rpcCode(at.mcp(op, "read_metrics", "read_metrics", `{"service":"x"}`, nil))
	if c != 0 || res["_meta"].(map[string]any)["dev.surya/trust"] != "tool_output" {
		t.Fatalf("read %d %v", c, res)
	}
	// globex never saw the rogue observation: its registry entry is still active.
	if c, _ := rpcCode(at.mcp(at.tok("globex", "gary", "operator"), "restart_service", "restart_service", `{"service":"x"}`, nil)); c != -32010 {
		t.Fatalf("cross-tenant quarantine leak: %d", c)
	}
}

func TestApprovalAbuse(t *testing.T) {
	at := startAgent(t)
	// Use globex (its restart tool is not quarantined by any tools/list in this test).
	op := at.tok("globex", "alice", "operator")
	_, data := rpcCode(at.mcp(op, "restart_service", "restart_service", `{"service":"checkout"}`, nil))
	id, _ := data["approvalId"].(string)
	if id == "" {
		t.Fatalf("no approval: %v", data)
	}
	decide := func(auth string) int {
		return at.send("POST", "/v1/approvals/"+id+"/decision", auth, "application/json", `{"approve":true}`, nil).status
	}
	if s := decide(at.tok("globex", "alice", "hitl_reviewer")); s != 403 {
		t.Errorf("self approval %d", s)
	}
	if s := decide(at.tok("acme", "mallory", "hitl_reviewer")); s != 404 {
		t.Errorf("cross-tenant decision %d", s)
	}
	if s := decide(at.tok("globex", "olivia", "operator")); s != 403 {
		t.Errorf("non-reviewer decision %d", s)
	}
	if s := decide(at.tok("globex", "bob", "hitl_reviewer")); s != 200 {
		t.Fatalf("approve %d", s)
	}
	meta := map[string]string{"dev.surya/approvalId": id}
	if c, _ := rpcCode(at.mcp(op, "restart_service", "restart_service", `{"service":"payments"}`, meta)); c != -32010 {
		t.Errorf("argument swap %d", c)
	}
	if c, _ := rpcCode(at.mcp(at.tok("globex", "eve", "operator"), "restart_service", "restart_service", `{"service":"checkout"}`, meta)); c != -32010 {
		t.Errorf("approval stolen by another requester %d", c)
	}
	if c, _ := rpcCode(at.mcp(at.tok("acme", "alice", "operator"), "restart_service", "restart_service", `{"service":"checkout"}`, meta)); c == 0 {
		t.Errorf("approval used across tenants")
	}
	if c, _ := rpcCode(at.mcp(op, "restart_service", "restart_service", `{"service":"checkout"}`, meta)); c != 0 {
		t.Fatalf("approved call %d", c)
	}
	if c, _ := rpcCode(at.mcp(op, "restart_service", "restart_service", `{"service":"checkout"}`, meta)); c != -32010 {
		t.Errorf("replay %d", c)
	}
	if n := at.upstreamCalls("restart_service"); n != 1 {
		t.Fatalf("restart executed %d times", n)
	}
}

func TestA2AIsolationAndCards(t *testing.T) {
	at := startAgent(t)
	msg := `{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"status?"}]}}`
	v1 := map[string]string{"A2A-Version": "1.0"}
	r := at.send("POST", "/message:send", at.tok("acme", "peer-a", "developer"), "application/json", msg, v1)
	if r.status != 200 {
		t.Fatalf("send %d %s", r.status, r.body)
	}
	var out struct{ Task struct{ ID string } }
	_ = json.Unmarshal([]byte(r.body), &out)
	if r := at.send("POST", "/message:send", at.tok("acme", "peer-a", "developer"), "application/json", msg, nil); r.status != 400 ||
		!strings.Contains(r.body, "VERSION_NOT_SUPPORTED") {
		t.Errorf("missing version %d", r.status)
	}
	absent := at.send("GET", "/tasks/00000000-0000-4000-8000-000000000000", at.tok("acme", "peer-a", "developer"), "", "", v1)
	for name, auth := range map[string]string{
		"other peer":   at.tok("acme", "peer-b", "developer"),
		"other tenant": at.tok("globex", "peer-a", "developer"),
	} {
		got := at.send("GET", "/tasks/"+out.Task.ID, auth, "", "", v1)
		if got.status != 404 || got.body != absent.body {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
	if r := at.send("GET", "/tasks/"+out.Task.ID, at.tok("acme", "peer-a", "developer"), "", "", v1); r.status != 200 {
		t.Errorf("owner read %d", r.status)
	}
	var card map[string]any
	_ = json.Unmarshal(at.card, &card)
	served := at.send("GET", "/.well-known/agent-card.json", "", "", "", nil)
	pub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	trust := a2agw.Trust{Keys: map[string]ed25519.PublicKey{"surya:card:2026-12": pub}}
	if _, err := trust.VerifyCard([]byte(served.body)); err != nil {
		t.Fatalf("served card does not verify: %v", err)
	}
	for i, f := range forgedCard(t, at.card) {
		if _, err := trust.VerifyCard(f); err == nil {
			t.Errorf("forged card %d verified", i)
		}
	}
}
