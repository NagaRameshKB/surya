//go:build dast

// Package dast is the dynamic application security test suite for the first network API
// (surya-gw, M2). It starts the real gateway wiring over TCP with a real PostgreSQL and an
// in-process OIDC issuer, then attacks it from the outside as an unauthenticated client,
// a forged-token client, and a legitimate tenant probing another tenant.
package dast

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const aud = "surya-gw"

type target struct {
	t        *testing.T
	url      string
	handler  http.Handler // the gateway's handler, also served over TLS in tls_attacks_test.go
	is       *testoidc.Issuer
	tenants  map[string][2]string // name -> tenant id, env id
	mu       sync.Mutex
	upstream map[string]int    // model -> calls
	lastBody map[string]string // model -> last request body it received
	db       *testpg.DB
}

// start runs the gateway with two tenants, a cheap non-hardened model and a hardened one.
// Each opt may edit the config before the gateway is built.
func start(t *testing.T, opts ...func(*gwconfig.Config)) *target {
	t.Helper()
	ctx := context.Background()
	db := testpg.New(t)
	tg := &target{t: t, tenants: map[string][2]string{}, db: db, upstream: map[string]int{}, lastBody: map[string]string{}}
	for _, name := range []string{"acme", "globex"} {
		tid, envs := db.Seed(t, name, map[string]string{"dev": "dev"})
		tg.tenants[name] = [2]string{tid, envs["dev"]}
		if _, err := db.Admin.Exec(ctx, `INSERT INTO surya.llm_budgets (tenant_id, environment_id,
			period_start, limit_micro_usd) VALUES ($1, $2, date_trunc('month', now() at time zone 'utc')::date, 50000)`,
			tid, envs["dev"]); err != nil {
			t.Fatal(err)
		}
	}
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Model     string
			MaxTokens int `json:"max_tokens"`
		}
		_ = json.Unmarshal(raw, &req)
		tg.mu.Lock()
		tg.upstream[req.Model]++
		tg.lastBody[req.Model] = string(raw)
		tg.mu.Unlock()
		fmt.Fprintf(w, `{"model":%q,"choices":[{"message":{"role":"assistant","content":"answer from %s"},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":%d}}`,
			req.Model, req.Model, len(raw)/4, req.MaxTokens) // spends what it was allowed to
	}))
	t.Cleanup(llm.Close)
	var cfg gwconfig.Config
	cfg.KEKEnv, cfg.CacheKeyEnv, cfg.CommitSHA = "KEK", "CK", strings.Repeat("e", 40)
	cfg.Cache.Enabled = true
	cfg.Router.MaxTokensCap = 2048
	cfg.Models = []gwconfig.Model{
		{Name: "local", Provider: "openai_compatible", BaseURL: llm.URL + "/v1", UpstreamModel: "local-up", Tier: "small", ContextWindow: 32000, InPerMTok: 100_000, OutPerMTok: 100_000},
		{Name: "hardened", Provider: "openai_compatible", BaseURL: llm.URL + "/v1", UpstreamModel: "hardened-up", Tier: "mid", InjectionHardened: true, ContextWindow: 32000, InPerMTok: 1_000_000, OutPerMTok: 1_000_000},
	}
	for _, o := range opts {
		o(&cfg)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32)))
	tg.is = testoidc.New(t)
	v, err := authn.New(ctx, authn.Config{IssuerURL: tg.is.URL, Audience: aud})
	if err != nil {
		t.Fatal(err)
	}
	rig := kstest.Start(t, nil)
	h, err := gwconfig.Build(ctx, cfg, gwconfig.Deps{
		DB: db.App, Authn: v.Middleware, Getenv: func(string) string { return key },
		Halt: rig.Plane.State, Gov: rig.Plane.Bus,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	tg.url, tg.handler = srv.URL, h
	return tg
}

func (tg *target) calls(model string) int {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	return tg.upstream[model]
}

// token returns a valid token for tenant with roles, with optional claim overrides.
func (tg *target) token(tenant string, roles []string, over map[string]any) string {
	ids := tg.tenants[tenant]
	c := map[string]any{"surya_tenant": ids[0], "surya_env": ids[1], "surya_env_kind": "dev", "surya_roles": roles}
	for k, v := range over {
		c[k] = v
	}
	return tg.is.Token(tg.t, aud, c)
}

type reply struct {
	status int
	header http.Header
	body   string
}

func (tg *target) send(method, path, auth, ctype, body string, hdr map[string]string) reply {
	tg.t.Helper()
	req, err := http.NewRequest(method, tg.url+path, strings.NewReader(body))
	if err != nil {
		tg.t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tg.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	r := reply{resp.StatusCode, resp.Header, string(b)}
	tg.checkHygiene(method+" "+path, r)
	return r
}

func (tg *target) chat(token, body string, hdr map[string]string) reply {
	return tg.send("POST", "/v1/chat/completions", "Bearer "+token, "application/json", body, hdr)
}

var leakMarkers = []string{"goroutine ", "panic", "pgx", "SQLSTATE", "runtime error", "/home/", ".go:", "surya.", "127.0.0.1"}

// checkHygiene runs on every response: no 5xx from client input (a deliberate 503 that
// says the kill switch is engaged is the one exception), hardening headers present, no
// internals in the body.
func (tg *target) checkHygiene(what string, r reply) {
	if r.status >= 500 && (r.status != 503 || !strings.Contains(r.body, `"HALTED"`) && !strings.Contains(r.body, `"type":"halted"`)) {
		tg.t.Errorf("%s: server error %d: %s", what, r.status, r.body)
	}
	for _, h := range []string{"X-Content-Type-Options", "Content-Security-Policy", "X-Frame-Options", "Cache-Control", "Referrer-Policy"} {
		if r.header.Get(h) == "" {
			tg.t.Errorf("%s: missing %s (status %d)", what, h, r.status)
		}
	}
	if r.header.Get("Server") != "" || r.header.Get("X-Powered-By") != "" {
		tg.t.Errorf("%s: server banner disclosed", what)
	}
	for _, m := range leakMarkers {
		if strings.Contains(r.body, m) {
			tg.t.Errorf("%s: response leaks %q: %s", what, m, r.body)
		}
	}
}

func b64(v any) string {
	raw, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// forge builds unsigned (alg none) and HMAC-signed tokens with otherwise valid claims.
func (tg *target) forge(alg string, claims map[string]any) string {
	head := b64(map[string]string{"alg": alg, "typ": "JWT", "kid": "k1"})
	body := head + "." + b64(claims)
	if alg == "none" {
		return body + "."
	}
	m := hmac.New(sha256.New, []byte("guessable-secret"))
	m.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
