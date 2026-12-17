package gwconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

var key = base64.StdEncoding.EncodeToString(make([]byte, 32))

func env(extra map[string]string) func(string) string {
	m := map[string]string{"KEK": key, "CK": key, "ANTH": "k"}
	for k, v := range extra {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func fakeLLM(t *testing.T) (*httptest.Server, *int) {
	calls := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/embeddings") {
			v := make([]float32, 384)
			v[0] = 1
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"embedding": v}}})
			return
		}
		*calls++
		fmt.Fprint(w, `{"model":"m","choices":[{"message":{"role":"assistant","content":"pong"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, calls
}

func testConfig(base string) Config {
	var c Config
	c.KEKEnv, c.CacheKeyEnv, c.CommitSHA = "KEK", "CK", strings.Repeat("a", 40)
	c.Cache.Enabled, c.Cache.Embedder = true, "emb"
	c.Models = []Model{
		{Name: "local", Provider: "openai_compatible", BaseURL: base + "/v1", UpstreamModel: "llama", Tier: "small", ContextWindow: 8000, InPerMTok: 1000, OutPerMTok: 1000},
		{Name: "emb", Provider: "openai_compatible", BaseURL: base + "/v1", UpstreamModel: "bge", Embedding: true, ContextWindow: 512},
		{Name: "claude", Provider: "anthropic", BaseURL: "https://api.anthropic.com", UpstreamModel: "claude-opus-5-5", APIKeyEnv: "ANTH", Tier: "frontier", InjectionHardened: true, ContextWindow: 1_000_000},
	}
	return c
}

func TestBuildServesGovernedRequests(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	if _, err := db.Admin.Exec(context.Background(), `INSERT INTO surya.llm_budgets (tenant_id, environment_id,
		period_start, limit_micro_usd) VALUES ($1, $2, date_trunc('month', now() at time zone 'utc')::date, 1000000)`,
		tid, envs["dev"]); err != nil {
		t.Fatal(err)
	}
	srv, calls := fakeLLM(t)
	authn := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(tenancy.WithPrincipal(r.Context(), tenancy.Principal{
				Issuer: "https://idp", Subject: "alice", TenantID: tid, EnvironmentID: envs["dev"],
				EnvKind: "dev", Roles: []string{"developer"},
			})))
		})
	}
	rig := kstest.Start(t, nil)
	h, err := Build(context.Background(), testConfig(srv.URL), Deps{
		DB: db.App, Authn: authn, Getenv: env(nil), HTTP: srv.Client(), Halt: rig.Plane.State, Gov: rig.Plane.Bus,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"messages":[{"role":"user","content":"ping"}],"max_tokens":8}`
	for i, want := range []string{"miss", "hit"} {
		r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get("X-Surya-Cache") != want || !strings.Contains(w.Body.String(), "pong") {
			t.Fatalf("request %d: %d %s %s", i, w.Code, w.Header().Get("X-Surya-Cache"), w.Body)
		}
	}
	if *calls != 1 {
		t.Fatalf("provider calls %d", *calls)
	}
	var types []string
	rows, _ := db.Admin.Query(context.Background(), `SELECT event_type FROM surya.audit_records ORDER BY seq`)
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		types = append(types, s)
	}
	if strings.Join(types, ",") != "llm.invoke,llm.complete,llm.cache_hit" {
		t.Fatalf("ledger %v", types)
	}
	if len(PolicyVersion()) != 64 || Server(":0", h, tlspolicy.Required).ReadHeaderTimeout == 0 || Server(":0", h, tlspolicy.Preferred).TLSConfig.MinVersion != tls.VersionTLS13 {
		t.Fatal("policy version / server timeouts")
	}
}

func TestBuildFailsClosedOnMissingSecrets(t *testing.T) {
	ok := Deps{DB: noDB{}, Authn: func(h http.Handler) http.Handler { return h }, Getenv: env(nil), Halt: openHalt{}, Gov: openGov{}}
	cfg := testConfig("http://127.0.0.1:1")
	if _, err := Build(context.Background(), cfg, Deps{}); err == nil {
		t.Error("missing deps accepted")
	}
	noKill := ok
	noKill.Halt = nil
	if _, err := Build(context.Background(), cfg, noKill); err == nil {
		t.Error("gateway built without a kill switch")
	}
	for name, get := range map[string]func(string) string{
		"kek":     env(map[string]string{"KEK": ""}),
		"cache":   env(map[string]string{"CK": "short"}),
		"api key": env(map[string]string{"ANTH": ""}),
	} {
		d := ok
		d.Getenv = get
		if _, err := Build(context.Background(), cfg, d); err == nil {
			t.Errorf("%s: missing secret accepted", name)
		}
	}
	bad := testConfig("http://127.0.0.1:1")
	bad.Models[0].Provider = "grpc"
	if _, err := Build(context.Background(), bad, ok); err == nil {
		t.Error("unknown provider accepted")
	}
	bad = testConfig("http://127.0.0.1:1")
	bad.Cache.Embedder = "claude"
	bad.Models[2].Embedding = true
	if _, err := Build(context.Background(), bad, ok); err == nil {
		t.Error("anthropic embedder accepted")
	}
}

type noDB struct{ tenancy.Beginner }

type openHalt struct{}

func (openHalt) Halted(context.Context) error { return nil }

type openGov struct{}

func (openGov) Check(context.Context, suryav1.TelemetryKind, string, string, string, []string) error {
	return nil
}
func (openGov) Spent(context.Context, int64) {}

// TestModelTLSLink: a model with a tls block reaches a mutual-TLS server (the Compose Ollama
// relay) with its own CA and client certificate; other models keep the shared client.
func TestModelTLSLink(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv, client := ca.Leaf(t, "ollama-tls", false), ca.Leaf(t, "surya-gw", true)
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(ca.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	pool.AppendCertsFromPEM(pem)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	s.TLS = tlspolicy.Required.Apply(&tls.Config{
		Certificates: []tls.Certificate{srv.Cert}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
	})
	s.StartTLS()
	t.Cleanup(s.Close)

	m := Model{Name: "local", BaseURL: s.URL + "/v1", TLS: &ModelTLS{CAFile: ca.CertFile, CertFile: client.CertFile, KeyFile: client.KeyFile}}
	hc, err := modelClient(m, tlspolicy.Required, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get(s.URL)
	if err != nil {
		t.Fatalf("model link: %v", err)
	}
	_ = resp.Body.Close()
	shared := &http.Client{}
	if got, _ := modelClient(Model{Name: "x"}, tlspolicy.Required, shared); got != shared {
		t.Error("model without tls did not keep the shared client")
	}
	for name, edit := range map[string]func(*Model){
		"http base url": func(m *Model) { m.BaseURL = "http://127.0.0.1:1/v1" },
		"missing ca":    func(m *Model) { m.TLS = &ModelTLS{CAFile: "/nonexistent.pem"} },
		"no ca":         func(m *Model) { m.TLS = &ModelTLS{CertFile: client.CertFile, KeyFile: client.KeyFile} },
	} {
		bad := m
		edit(&bad)
		if _, err := modelClient(bad, tlspolicy.Required, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// BuildGateway fails closed on a broken model tls block and on an unknown mode.
	ok := Deps{DB: noDB{}, Getenv: env(nil), Halt: openHalt{}, Gov: openGov{}}
	cfg := testConfig("http://127.0.0.1:1")
	cfg.Models[0].BaseURL, cfg.Models[0].TLS = "https://127.0.0.1:1/v1", &ModelTLS{CAFile: "/nonexistent.pem"}
	if _, err := BuildGateway(context.Background(), cfg, ok); err == nil {
		t.Error("gateway built with an unreadable model CA")
	}
	cfg = testConfig("http://127.0.0.1:1")
	cfg.PostQuantumTLS = "off"
	if _, err := BuildGateway(context.Background(), cfg, ok); err == nil {
		t.Error("gateway built with an unknown post_quantum_tls mode")
	}
}
