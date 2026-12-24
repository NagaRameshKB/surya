package agentgw

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/console"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/mcpgw"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/release/eval"
	"github.com/NagaRameshKB/surya/internal/release/github"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

type noActions struct{}

func (noActions) Verify(context.Context, string) (github.Claims, error) {
	return github.Claims{}, github.ErrToken
}

type noPrompts struct{}

func (noPrompts) Load(context.Context, string) (prompts.Prompt, error) { return prompts.Prompt{}, nil }

func example(t *testing.T) []byte {
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParse(t *testing.T) {
	c, err := Parse(example(t))
	if err != nil || c.A2A.Agent != "triage" || c.Temporal.Namespace != "surya" || len(c.MCPServers) != 1 ||
		len(c.SecretBackends) != 1 || c.Console.ClientID != "surya-console" ||
		c.PostQuantumTLS != "preferred" || len(c.OIDC.Algorithms) != 3 {
		t.Fatalf("%+v %v", c, err)
	}
	env := strings.Replace(string(example(t)), "credential: none}", "credential: environment}", 1)
	if c, err := Parse([]byte(env)); err != nil || c.MCPServers[0].Credential != "environment" {
		t.Fatalf("environment credential: %v", err)
	}
	old := strings.Replace(string(example(t)), "credential: none}", `credential: none, protocol: "2025-11-25"}`, 1)
	if c, err := Parse([]byte(old)); err != nil || c.MCPServers[0].Protocol != mcpgw.VersionLegacy {
		t.Fatalf("older MCP server: %v", err)
	}
	fixed := strings.Replace(string(example(t)), "credential: none}", `credential: none, url: "https://mcp.demo-ops.internal/mcp"}`, 1)
	if c, err := Parse([]byte(fixed)); err != nil || c.MCPServers[0].URL != "https://mcp.demo-ops.internal/mcp" {
		t.Fatalf("fixed server URL: %v", err)
	}
	bad := map[string]string{
		"http mcp url":         strings.Replace(fixed, "https://mcp.demo-ops.internal/mcp\"}", "http://mcp.demo-ops.internal/mcp\"}", 1),
		"unknown mcp protocol": strings.Replace(old, "2025-11-25\"}", "2024-11-05\"}", 1),
		"credential backend":   strings.Replace(string(example(t)), "credential: none", "credential: vault", 1),
		"duplicate server":     strings.Replace(string(example(t)), "  - {name: demo-ops, credential: none}", "  - {name: demo-ops, credential: none}\n  - {name: demo-ops, credential: none}", 1),
		"a2a without temporal": strings.Replace(string(example(t)), "temporal:\n", "temporal_off:\n", 1),
		"http issuer":          strings.Replace(string(example(t)), "https://idp", "http://idp", 1),
		"duplicate backend": strings.Replace(string(example(t)), "secret_backends:\n", "secret_backends:\n  - {name: idp-dev, kind: token_exchange, "+
			"token_endpoint: \"https://x\", subject_token_file: /t, audiences: {a: b}}\n", 1),
		"http token endpoint": strings.Replace(string(example(t)), "token_endpoint: https://", "token_endpoint: http://", 1),
		"unknown pq tls mode": strings.Replace(string(example(t)), "post_quantum_tls: preferred", "post_quantum_tls: classical", 1),
		"hmac jwt algorithm":  strings.Replace(string(example(t)), "algorithms: [RS256,", "algorithms: [HS256,", 1),
		"force_hitl unbound":  strings.Replace(string(example(t)), "force_hitl_tools: [demo-ops/restart_service]", "force_hitl_tools: [demo-ops/drop_table]", 1),
	}
	if len(c.A2A.ForceHITLTools) != 1 || c.A2A.ForceHITLTools[0] != "demo-ops/restart_service" {
		t.Fatalf("a2a force_hitl_tools: %v", c.A2A.ForceHITLTools)
	}
	hybrid, err := signing.GenerateKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	pq := strings.ReplaceAll(string(example(t)), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", hybrid.Public().String())
	if c, err := Parse([]byte(pq)); err != nil || c.Killswitch.PublicKeys["halt:2026-12"] != hybrid.Public().String() {
		t.Fatalf("hybrid tool and halt keys: %v", err)
	}
	bad["unknown key algorithm"] = strings.Replace(string(example(t)), "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"", "\"rsa:AAAA\"", 1)
	withTLS := strings.Replace(string(example(t)), "  hitl_timeout_seconds: 86400\n", "  hitl_timeout_seconds: 86400\n  tls: {ca_file: /etc/surya/temporal/ca.crt, server_name: temporal}\n", 1)
	if c, err := Parse([]byte(withTLS)); err != nil || c.Temporal.TLS == nil || c.Temporal.TLS.ServerName != "temporal" {
		t.Fatalf("temporal tls: %+v %v", c.Temporal, err)
	}
	bad["temporal tls extra"] = strings.Replace(withTLS, "server_name: temporal}", "server_name: temporal, insecure_skip_verify: true}", 1)
	if reaperInterval(c) != 30*time.Second {
		t.Errorf("default lease reaper interval %v, want 30s", reaperInterval(c))
	}
	reap := strings.Replace(string(example(t)), "post_quantum_tls: preferred", "post_quantum_tls: preferred\nlease_reaper_interval_seconds: 10", 1)
	if c, err := Parse([]byte(reap)); err != nil || reaperInterval(c) != 10*time.Second {
		t.Fatalf("lease_reaper_interval_seconds: %v", err)
	}
	bad["reaper every second"] = strings.Replace(reap, "lease_reaper_interval_seconds: 10", "lease_reaper_interval_seconds: 1", 1)
	bad["reaper every hour"] = strings.Replace(reap, "lease_reaper_interval_seconds: 10", "lease_reaper_interval_seconds: 3600", 1)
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
	rig := kstest.Start(t, nil)
	c, _ := Parse(example(t))
	c.Killswitch.PublicKeys, c.Killswitch.SigningKeyID = rig.Cfg.Killswitch.PublicKeys, kstest.KeyID
	c.Killswitch.Replicas = 1
	c.Sandbox = nil // needs a cluster CA; covered by TestSandboxCluster
	seed := make([]byte, ed25519.SeedSize)
	relSeed := make([]byte, ed25519.SeedSize)
	relSeed[0] = 7
	relPub, _ := ed25519.NewKeyFromSeed(relSeed).Public().(ed25519.PublicKey)
	c.ToolKeys["release:2026-12"] = base64.StdEncoding.EncodeToString(relPub)
	env := map[string]string{
		"SURYA_A2A_CARD_KEY": base64.StdEncoding.EncodeToString(seed), "SURYA_HALT_KEY": rig.Seed,
		"SURYA_RELEASE_KEY": base64.StdEncoding.EncodeToString(relSeed),
		"SURYA_KEK":         base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}
	pass := func(h http.Handler) http.Handler { return h }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := Deps{DB: db.App, Authn: pass, Getenv: func(k string) string { return env[k] }, Plane: rig.Plane, Actions: noActions{}}
	if _, err := Build(ctx, c, d); err == nil {
		t.Fatal("a2a without runs accepted")
	}
	var registered *orchestrator.Activities
	var evals *eval.Activities
	d.Runs = &orchestrator.Runs{}
	d.Worker = func(a *orchestrator.Activities) { registered = a }
	d.EvalWorker = func(a *eval.Activities) { evals = a }
	if _, err := Build(ctx, c, d); err == nil {
		t.Fatal("worker without prompt registry accepted")
	}
	d.Prompts = noPrompts{}
	c.MCPServers[0].Protocol = mcpgw.VersionLegacy
	b, err := Build(ctx, c, d)
	if err == nil && b.MCP.Protocols["demo-ops"] != mcpgw.VersionLegacy {
		t.Fatal("the configured MCP revision did not reach the gateway")
	}
	if err != nil {
		t.Fatal(err)
	}
	readyz := func() int {
		w := httptest.NewRecorder()
		b.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
		return w.Code
	}
	if got := readyz(); got != 200 {
		t.Fatalf("synced agentgw not ready: %d", got)
	}
	if _, ok := b.Console.Slots.(*console.NATSSlots); !ok {
		t.Fatal("console stream limits must be counted across replicas (NATS slots)")
	}
	if registered == nil || registered.Tools == nil || registered.Halts == nil || b.HITL.OnDecision == nil ||
		evals == nil || b.Release == nil || b.MCP.Delegation == nil {
		t.Fatal("worker not wired")
	}
	if registered.Baselines == nil || registered.Sentinel.MinRuns != 20 || registered.Sentinel.MinSupport != 3 {
		t.Fatalf("behaviour baselines not wired from the example config: %+v", registered.Sentinel)
	}
	for path, want := range map[string]int{
		"/healthz": 200, "/.well-known/agent-card.json": 200, "/v1/halts/status": 200,
		"/v1/environments": 503, "/v1/releases": 503, "/v1/releases/evaluations": 503,
	} {
		rec := httptest.NewRecorder()
		b.Handler.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want || rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	env["SURYA_RELEASE_KEY"] = base64.StdEncoding.EncodeToString(seed)
	if _, err := Build(ctx, c, d); err == nil || !strings.Contains(err.Error(), "does not trust release key") {
		t.Fatalf("untrusted release key accepted: %v", err)
	}
	env["SURYA_RELEASE_KEY"] = "short"
	if _, err := Build(ctx, c, d); err == nil {
		t.Fatal("bad release key accepted")
	}
	env["SURYA_RELEASE_KEY"] = base64.StdEncoding.EncodeToString(relSeed)
	env["SURYA_HALT_KEY"] = base64.StdEncoding.EncodeToString(seed)
	if _, err := Build(ctx, c, d); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("foreign halt key accepted: %v", err)
	}
	env["SURYA_HALT_KEY"] = "short"
	if _, err := Build(ctx, c, d); err == nil {
		t.Fatal("bad halt key accepted")
	}
	env["SURYA_HALT_KEY"] = rig.Seed
	env["SURYA_A2A_CARD_KEY"] = "short"
	if _, err := Build(ctx, c, d); err == nil {
		t.Fatal("bad card key accepted")
	}
	c.ToolKeys = map[string]string{"k": "!!"}
	if _, err := Build(ctx, c, d); err == nil {
		t.Fatal("bad tool key accepted")
	}
	if _, err := Build(ctx, c, Deps{DB: db.App, Authn: pass, Getenv: os.Getenv}); err == nil {
		t.Fatal("missing plane accepted")
	}
	c.ToolKeys = map[string]string{"k": base64.StdEncoding.EncodeToString(make([]byte, 32))} // the placeholder
	if _, err := Build(ctx, c, d); err == nil {
		t.Fatal("small-order placeholder tool key accepted")
	}
	c.A2A, c.Release, c.ToolKeys = nil, nil, map[string]string{"k": base64.StdEncoding.EncodeToString(relPub)}
	if _, err := Build(ctx, c, Deps{DB: db.App, Authn: pass, Getenv: d.Getenv, Plane: rig.Plane}); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxCluster(t *testing.T) {
	var c Config
	if k, err := sandboxCluster(c); k != nil || err != nil {
		t.Fatal("unconfigured sandbox")
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	dir := t.TempDir()
	ca := dir + "/ca.pem"
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(ca, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Parse(example(t))
	if err != nil {
		t.Fatal(err)
	}
	c.Sandbox.APIServer, c.Sandbox.CAFile = srv.URL, ca
	k, err := sandboxCluster(c)
	if err != nil || k.Namespace != "surya-sandboxes" {
		t.Fatalf("%+v %v", k, err)
	}
	c.Sandbox.CAFile = dir + "/missing.pem"
	if _, err := sandboxCluster(c); err == nil {
		t.Fatal("missing CA accepted")
	}
	if err := os.WriteFile(ca, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Sandbox.CAFile = ca
	if _, err := sandboxCluster(c); err == nil {
		t.Fatal("empty CA accepted")
	}
}
