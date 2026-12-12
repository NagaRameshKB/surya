package agentgw

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func example(t *testing.T) []byte {
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParse(t *testing.T) {
	c, err := Parse(example(t))
	if err != nil || c.A2A.Agent != "triage" || c.Temporal.Namespace != "surya" || len(c.MCPServers) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	bad := map[string]string{
		"credential backend":   strings.Replace(string(example(t)), "credential: none", "credential: vault", 1),
		"duplicate server":     strings.Replace(string(example(t)), "  - {name: demo-ops, credential: none}", "  - {name: demo-ops, credential: none}\n  - {name: demo-ops, credential: none}", 1),
		"a2a without temporal": strings.Replace(string(example(t)), "temporal:\n", "temporal_off:\n", 1),
		"http issuer":          strings.Replace(string(example(t)), "https://idp", "http://idp", 1),
	}
	for name, raw := range bad {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Load("/nonexistent.yaml"); err == nil {
		t.Error("missing file")
	}
}

func TestBuild(t *testing.T) {
	db := testpg.New(t)
	c, _ := Parse(example(t))
	seed := make([]byte, ed25519.SeedSize)
	env := map[string]string{"SURYA_A2A_CARD_KEY": base64.StdEncoding.EncodeToString(seed)}
	pass := func(h http.Handler) http.Handler { return h }
	d := Deps{DB: db.App, Authn: pass, Getenv: func(k string) string { return env[k] }}
	if _, err := Build(context.Background(), c, d); err == nil {
		t.Fatal("a2a without runs accepted")
	}
	var registered *orchestrator.Activities
	d.Runs = &orchestrator.Runs{}
	d.Worker = func(a *orchestrator.Activities) { registered = a }
	b, err := Build(context.Background(), c, d)
	if err != nil {
		t.Fatal(err)
	}
	if registered == nil || registered.Tools == nil || b.HITL.OnDecision == nil {
		t.Fatal("worker not wired")
	}
	for path, want := range map[string]int{"/healthz": 200, "/.well-known/agent-card.json": 200} {
		rec := httptest.NewRecorder()
		b.Handler.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	env["SURYA_A2A_CARD_KEY"] = "short"
	if _, err := Build(context.Background(), c, d); err == nil {
		t.Fatal("bad card key accepted")
	}
	c.ToolKeys = map[string]string{"k": "!!"}
	if _, err := Build(context.Background(), c, d); err == nil {
		t.Fatal("bad tool key accepted")
	}
	if _, err := Build(context.Background(), c, Deps{}); err == nil {
		t.Fatal("missing deps accepted")
	}
	c.A2A, c.ToolKeys = nil, map[string]string{"k": base64.StdEncoding.EncodeToString(make([]byte, 32))}
	if _, err := Build(context.Background(), c, Deps{DB: db.App, Authn: pass, Getenv: os.Getenv}); err != nil {
		t.Fatal(err)
	}
}
