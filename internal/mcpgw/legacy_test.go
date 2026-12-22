package mcpgw_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/mcpgw"
)

// legacyServer speaks MCP 2025-11-25 only: a request without a session is refused, as
// Playwright's server does.
type legacyServer struct {
	mu      sync.Mutex
	log     []string // verb/method @ session
	hdr     http.Header
	version string // answered to initialize
	session string
	mode    string // "", "stall", "slowdelete", "500", "ask", "noinit"
}

func (s *legacyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var m struct {
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&m)
	what := m.Method
	if r.Method != http.MethodPost {
		what = r.Method
	}
	s.mu.Lock()
	s.log = append(s.log, what+"@"+r.Header.Get("Mcp-Session-Id"))
	if what == "tools/call" {
		s.hdr = r.Header.Clone()
	}
	session, mode, version := s.session, s.mode, s.version
	s.mu.Unlock()
	if what != "initialize" && (r.Header.Get("Mcp-Session-Id") != session || r.Header.Get("MCP-Protocol-Version") != mcpgw.VersionLegacy) {
		http.Error(w, "Server not initialized", http.StatusBadRequest)
		return
	}
	switch what {
	case "initialize":
		if _, modern := m.Params["_meta"]; modern || len(m.Params["capabilities"].(map[string]any)) != 0 {
			http.Error(w, "unexpected params", http.StatusBadRequest)
			return
		}
		if session != "" {
			w.Header()["Mcp-Session-Id"] = []string{session}
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"old","version":"1"}}}`, version)
	case "notifications/initialized":
		if mode == "noinit" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"restart_service","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}}`)
	case "tools/call":
		switch mode {
		case "stall", "slowdelete":
			<-r.Context().Done()
			return
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "id: 0\ndata:\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n"+
			"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"old but fine\"}]}}\n\n"+
			"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"elicitation/create\",\"params\":{\"message\":\"password?\"}}\n\n")
	case http.MethodDelete:
		if mode == "slowdelete" {
			time.Sleep(time.Second)
		}
		w.WriteHeader(http.StatusMethodNotAllowed) // allowed by the specification
	}
}

func (s *legacyServer) seen() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.log, " ")
}

const fullSession = "initialize@ notifications/initialized@s-1 tools/call@s-1 DELETE@s-1"

func legacyFx(t *testing.T) (*fx, *legacyServer, context.Context) {
	t.Helper()
	f := newFx(t)
	s := &legacyServer{version: mcpgw.VersionLegacy, session: "s-1"}
	f.up.instead = s
	f.gw.Protocols = map[string]string{"demo-ops": mcpgw.VersionLegacy}
	return f, s, f.ctx("dev", "alice", "pwd", "developer")
}

func TestLegacyServerGetsOneSessionPerCall(t *testing.T) {
	f, s, dev := legacyFx(t)
	f.annotate()
	for range 2 {
		s.log = nil
		o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("checkout"), nil)
		if js, _ := json.Marshal(o.Result["content"]); o.code() != 0 || !strings.Contains(string(js), "old but fine") {
			t.Fatalf("result %s %+v", js, o.Error)
		}
		if s.seen() != fullSession {
			t.Fatalf("exchange %q", s.seen())
		}
	}
	if s.hdr.Get("Authorization") != "Bearer leased-token" || s.hdr.Get("Mcp-Param-Service") != "" || s.hdr.Get("Mcp-Method") != "" {
		t.Fatalf("headers %v", s.hdr)
	}
	if f.backend.issued != 2 || f.backend.revoked != 2 {
		t.Fatalf("leases %d/%d", f.backend.issued, f.backend.revoked)
	}
	// Servers may also run without sessions; then there is nothing to close.
	s.session, s.log = "", nil
	if o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("x"), nil); o.code() != 0 || strings.Contains(s.seen(), "DELETE") {
		t.Fatalf("sessionless: %+v %s", o.Error, s.seen())
	}
	// The drift check speaks the configured revision too: the lying tool is quarantined.
	o := f.send(dev, "demo-ops", "tools/list", "", nil, nil)
	if js, _ := json.Marshal(o.Result); o.code() != 0 || strings.Contains(string(js), "restart_service") {
		t.Fatalf("drift not seen on a legacy server: %s", js)
	}
}

func TestLegacyFailuresCloseTheSession(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*legacyServer)
		want string
	}{
		"call fails":        {func(s *legacyServer) { s.mode = "500" }, fullSession},
		"not ready":         {func(s *legacyServer) { s.mode = "noinit" }, "initialize@ notifications/initialized@s-1 DELETE@s-1"},
		"downgrade":         {func(s *legacyServer) { s.version = "2024-11-05" }, "initialize@ DELETE@s-1"},
		"other revision":    {func(s *legacyServer) { s.version = mcpgw.Version }, "initialize@ DELETE@s-1"},
		"malformed session": {func(s *legacyServer) { s.session = "a b" }, "initialize@"},
	} {
		f, s, dev := legacyFx(t)
		c.edit(s)
		if o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("x"), nil); o.code() != -32011 || s.seen() != c.want || f.backend.revoked != 1 {
			t.Errorf("%s: %+v, exchange %q, revoked %d", name, o.Error, s.seen(), f.backend.revoked)
		}
	}
}

func TestProtocolComesFromConfigOnly(t *testing.T) {
	f, s, dev := legacyFx(t)
	f.gw.Protocols = nil // the operator did not opt in: no handshake, whatever the server says
	if o := f.send(dev, "demo-ops", "tools/call", "read_metrics", args("x"), nil); o.code() != -32011 || s.seen() != "tools/call@" {
		t.Fatalf("%+v %q", o.Error, s.seen())
	}
}

func TestHaltEndsALegacyCallAndItsSession(t *testing.T) {
	f, s, _ := legacyFx(t)
	h := newHalter()
	f.gw.Halt, s.mode = h, "slowdelete"
	agent := f.ctx("dev", "agent:triage", "", "agent_runtime")
	done := make(chan rpcOut, 1)
	go func() { done <- f.send(agent, "demo-ops", "tools/call", "read_metrics", agentArgs("run-9", nil), nil) }()
	wait := func(what string) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); !strings.Contains(s.seen(), what); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("no %s: %q", what, s.seen())
			}
		}
	}
	wait("tools/call@s-1")
	h.halt("run-9")
	select {
	case o := <-done:
		if o.code() != -32014 {
			t.Fatalf("ended with %+v", o.Error)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("not stopped within 100 ms: the halt waited for the session to close")
	}
	wait("DELETE@s-1")
}
