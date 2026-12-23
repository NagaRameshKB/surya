//go:build chaos

package chaos

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const gwAud = "surya-gw"

// provider is an OpenAI-compatible model server that can be taken down (503, then reset).
type provider struct {
	calls    atomic.Int64 // requests answered
	attempts atomic.Int64 // every request, answered or not
	down     atomic.Bool
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.ReadAll(r.Body)
	if p.attempts.Add(1); p.down.Load() {
		if hj, ok := w.(http.Hijacker); ok && p.attempts.Load()%2 == 0 { // alternate: reset / 503
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
				return
			}
		}
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
		return
	}
	p.calls.Add(1)
	fmt.Fprint(w, `{"model":"local-up","choices":[{"message":{"role":"assistant","content":"provider answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":8,"completion_tokens":4}}`)
}

// gwTarget is a running surya-gw (the real gwconfig wiring) whose PostgreSQL link goes through
// a cut-able proxy, whose halt plane is a real NATS server, and whose model can go down.
type gwTarget struct {
	t        *testing.T
	url      string
	is       *testoidc.Issuer
	db       *testpg.DB
	pg       *proxy
	rig      *kstest.Rig
	model    *provider
	tid, env string
	n        atomic.Int64
}

// startGW starts the gateway; each opt may edit its config, given the model server's URL.
func startGW(t *testing.T, opts ...func(cfg *gwconfig.Config, modelURL string)) *gwTarget {
	t.Helper()
	ctx := context.Background()
	tg := &gwTarget{t: t, db: testpg.New(t), model: &provider{}}
	var envs map[string]string
	tg.tid, envs = tg.db.Seed(t, "acme", map[string]string{"dev": "dev"})
	tg.env = envs["dev"]
	if _, err := tg.db.Admin.Exec(ctx, `INSERT INTO surya.llm_budgets (tenant_id, environment_id, period_start,
		limit_micro_usd) VALUES ($1, $2, date_trunc('month', now() at time zone 'utc')::date, 50000000)`, tg.tid, tg.env); err != nil {
		t.Fatal(err)
	}
	llm := httptest.NewServer(tg.model)
	t.Cleanup(llm.Close)

	cc := tg.db.ConnConfigAs("surya_app")
	tg.pg = newProxy(t, net.JoinHostPort(cc.Host, fmt.Sprint(cc.Port)))
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig = cc.Copy()
	pc.ConnConfig.Host, pc.ConnConfig.Port = "127.0.0.1", uint16(tg.pg.ln.Addr().(*net.TCPAddr).Port)
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	var cfg gwconfig.Config
	cfg.KEKEnv, cfg.CacheKeyEnv, cfg.CommitSHA = "KEK", "CK", strings.Repeat("e", 40)
	cfg.Cache.Enabled = true
	cfg.Router.MaxTokensCap = 2048
	cfg.Models = []gwconfig.Model{{
		Name: "local", Provider: "openai_compatible", BaseURL: llm.URL + "/v1",
		UpstreamModel: "local-up", Tier: "small", ContextWindow: 32000, InPerMTok: 100, OutPerMTok: 100,
	}}
	for _, o := range opts {
		o(&cfg, llm.URL)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32)))
	tg.is = testoidc.New(t)
	v, err := authn.New(ctx, authn.Config{IssuerURL: tg.is.URL, Audience: gwAud})
	if err != nil {
		t.Fatal(err)
	}
	tg.rig = kstest.Start(t, nil)
	h, err := gwconfig.Build(ctx, cfg, gwconfig.Deps{
		DB: pool, Authn: v.Middleware, Getenv: func(string) string { return key },
		Halt: tg.rig.Plane.State, Gov: tg.rig.Plane.Bus,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	tg.url = srv.URL
	return tg
}

// chat sends a prompt that has never been sent before, so the cache can never answer it.
func (tg *gwTarget) chat() reply { return tg.chatAs("dev", "developer", nil) }

func (tg *gwTarget) chatAs(sub, role string, hdr map[string]string) reply {
	tg.t.Helper()
	tok := tg.is.Token(tg.t, gwAud, map[string]any{
		"sub": sub, "surya_tenant": tg.tid, "surya_env": tg.env, "surya_env_kind": "dev", "surya_roles": []string{role},
	})
	body := fmt.Sprintf(`{"messages":[{"role":"user","content":"chaos question %d"}],"max_tokens":16}`, tg.n.Add(1))
	req, _ := http.NewRequest("POST", tg.url+"/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tg.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	r := reply{resp.StatusCode, string(b)}
	for _, m := range leaks {
		if strings.Contains(r.body, m) {
			tg.t.Errorf("chat leaks %q: %s", m, r.body)
		}
	}
	return r
}

func answered(r reply) bool { return r.status == 200 && strings.Contains(r.body, "provider answer") }
