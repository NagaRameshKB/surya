//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/llmgw/router"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// TestGatewaySlice: OIDC token -> authn -> OPA llm.invoke -> budget -> audit -> provider
// failover -> encrypted cache, then the ledger verifies independently.
func TestGatewaySlice(t *testing.T) {
	ctx := context.Background()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	if _, err := db.Admin.Exec(ctx, `INSERT INTO surya.llm_budgets (tenant_id, environment_id, period_start,
		limit_micro_usd) VALUES ($1, $2, date_trunc('month', now() at time zone 'utc')::date, 5000000)`,
		tid, envs["dev"]); err != nil {
		t.Fatal(err)
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	upCalls := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upCalls++
		fmt.Fprint(w, `{"model":"llama","choices":[{"message":{"role":"assistant","content":"4"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":1}}`)
	}))
	defer up.Close()

	var cfg gwconfig.Config
	cfg.KEKEnv, cfg.CacheKeyEnv, cfg.CommitSHA = "KEK", "CK", strings.Repeat("f", 40)
	cfg.Cache.Enabled = true
	cfg.Models = []gwconfig.Model{
		{Name: "primary", Provider: "openai_compatible", BaseURL: down.URL + "/v1", UpstreamModel: "x", Tier: "small", ContextWindow: 8000, InPerMTok: 1_000_000, OutPerMTok: 1_000_000},
		{Name: "backup", Provider: "openai_compatible", BaseURL: up.URL + "/v1", UpstreamModel: "llama", Tier: "small", ContextWindow: 8000, InPerMTok: 2_000_000, OutPerMTok: 2_000_000},
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	is := testoidc.New(t)
	v, err := authn.New(ctx, authn.Config{IssuerURL: is.URL, Audience: "surya-gw"})
	if err != nil {
		t.Fatal(err)
	}
	rig := kstest.Start(t, nil)
	h, err := gwconfig.Build(ctx, cfg, gwconfig.Deps{
		DB: db.App, Authn: v.Middleware, Halt: rig.Plane.State, Gov: rig.Plane.Bus,
		Getenv: func(string) string { return key },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	ask := func(roles ...string) (*http.Response, map[string]any) {
		tok := is.Token(t, "surya-gw", map[string]any{
			"surya_tenant": tid, "surya_env": envs["dev"],
			"surya_env_kind": "dev", "surya_roles": roles,
		})
		req, _ := http.NewRequest("POST", srv.URL+"/v1/chat/completions",
			strings.NewReader(`{"messages":[{"role":"user","content":"2+2? my card is 4111 1111 1111 1111"}],"max_tokens":4}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp, body
	}
	if resp, _ := ask("viewer"); resp.StatusCode != 403 {
		t.Fatalf("viewer may not invoke: %d", resp.StatusCode)
	}
	resp, body := ask("developer")
	if resp.StatusCode != 200 || resp.Header.Get("X-Surya-Served-Model") != "backup" {
		t.Fatalf("failover: %d %v %v", resp.StatusCode, resp.Header, body)
	}
	if resp, _ := ask("developer"); resp.Header.Get("X-Surya-Cache") != "hit" || upCalls != 1 {
		t.Fatalf("second call should hit the cache (upstream calls %d)", upCalls)
	}
	if resp, _ := ask("developer", "operator"); resp.Header.Get("X-Surya-Cache") != "miss" {
		t.Fatal("a different role scope must not share cache entries")
	}

	head, n, err := audit.VerifyDB(ctx, db.Auditor, tid, nil)
	if err != nil || n != 5 { // invoke+complete, cache_hit, invoke+complete
		t.Fatalf("ledger verify: n=%d head=%v err=%v", n, head, err)
	}
	var spent, reserved int64
	_ = db.Admin.QueryRow(ctx, `SELECT spent_micro_usd, reserved_micro_usd FROM surya.llm_budgets`).Scan(&spent, &reserved)
	if spent != 2*router.Cost(router.Model{InPerMTok: 2_000_000, OutPerMTok: 2_000_000}, 12, 1) || reserved != 0 {
		t.Fatalf("budget spent=%d reserved=%d", spent, reserved)
	}
	var leaked int
	_ = db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records WHERE payload::text LIKE '%4111%' OR payload::text LIKE '%2+2%'`).Scan(&leaked)
	var plain int
	_ = db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.llm_cache WHERE position('4111' in convert_from(ciphertext, 'SQL_ASCII')) > 0`).Scan(&plain)
	if leaked != 0 || plain != 0 {
		t.Fatalf("prompt/PII stored in clear: audit=%d cache=%d", leaked, plain)
	}
}
