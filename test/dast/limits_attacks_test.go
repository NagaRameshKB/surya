//go:build dast

package dast

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Budgets and run limits per agent (docs/design/agent-registration.md, section 5, rules 3 and 6):
// an agent cannot spend or run past its record, whatever it sends.

func TestAgentCannotOverspendOrOutlive(t *testing.T) {
	keys, priv := regtest.Keys(t)
	tg := start(t, func(c *gwconfig.Config) {
		c.PromptKeys = map[string]string{regtest.KeyID: keys[regtest.KeyID].String()}
	})
	ids := tg.tenants["acme"]
	reg := &agents.Registry{DB: tg.db.App, Keys: keys}
	admin := regtest.Ctx(ids[0], ids[1], "dev", "admin", "tenant_admin")
	regtest.RegisterAgent(t, admin, reg, priv, "p", regtest.ExternalAgent("refunds"))
	regtest.BindLogin(t, admin, reg, priv, "refunds", tg.is.URL, "svc-refunds")
	tg.db.RequireRegistration(t, ids[1])
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tg.db.Admin.Exec(context.Background(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	const runID = "11111111-2222-4333-8444-555555555555"
	exec(`INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent, requested_by, state, kind)
		VALUES ($1, $2, $3, 'refunds', 'svc-refunds', 'TASK_STATE_WORKING', 'client')`, ids[0], ids[1], runID)
	tok, run := tg.token("acme", []string{"agent_client"}, map[string]any{"sub": "svc-refunds"}), map[string]string{"X-Surya-Run-Id": runID}
	if r := tg.chat(tok, ask, run); r.status != 200 {
		t.Fatalf("baseline: %d %s", r.status, r.body)
	}
	before := tg.calls("local-up") + tg.calls("hardened-up")
	exec(`INSERT INTO surya.agent_budget_limits (tenant_id, environment_id, agent, limit_micro_usd, set_by) VALUES ($1, $2, 'refunds', 0, 'ann')`, ids[0], ids[1])
	if r := tg.chat(tok, strings.Replace(ask, "France", "Spain", 1), run); r.status != 402 {
		t.Errorf("no budget left: %d %s", r.status, r.body)
	}
	exec(`DELETE FROM surya.agent_budget_limits`)
	exec(`UPDATE surya.agent_runs SET started_at = now() - interval '61 minutes'`)
	// The first answer is cached and the run was confirmed a moment ago: neither helps.
	if r := tg.chat(tok, ask, run); r.status != 403 || !strings.Contains(r.body, "run_ended") || !strings.Contains(r.body, `"scope":"run"`) {
		t.Errorf("run past its time: %d %s", r.status, r.body)
	}
	if r := tg.chat(tok, ask, run); r.status != 403 {
		t.Errorf("run used after its end: %d %s", r.status, r.body)
	}
	if n := tg.calls("local-up") + tg.calls("hardened-up") - before; n != 0 {
		t.Fatalf("refused calls reached a model %d times", n)
	}
}

// Parallel calls cannot slip past the last allowed tool call.
func TestAgentCannotRaceItsToolCallLimit(t *testing.T) {
	at := startAgent(t)
	at.bind("refunds", "svc-refunds")
	at.db.RequireRegistration(t, at.tenants["acme"][1])
	bot := at.tok("acme", "svc-refunds", "agent_client")
	r := at.send("POST", "/v1/runs", bot, "application/json", `{"version":"v1","launch":"service"}`, nil)
	if r.status != 201 {
		t.Fatalf("%d %s", r.status, r.body)
	}
	if _, err := at.db.Admin.Exec(context.Background(), `UPDATE surya.agent_runs SET tool_calls = 98`); err != nil {
		t.Fatal(err)
	}
	meta := map[string]string{"dev.surya/runId": field(r, "run_id")}
	before := at.upstreamCalls("read_metrics")
	var wg sync.WaitGroup
	for i := range 4 { // different arguments: the governor stops a loop of equal calls first
		wg.Add(1)
		go func() {
			defer wg.Done()
			at.mcp(bot, "read_metrics", "read_metrics", fmt.Sprintf(`{"service":"svc-%d"}`, i), meta)
		}()
	}
	wg.Wait()
	if n := at.upstreamCalls("read_metrics") - before; n != 2 {
		t.Fatalf("%d calls reached the tool, the record had room for 2", n)
	}
	if c, _ := rpcCode(at.mcp(bot, "read_metrics", "read_metrics", `{"service":"checkout"}`, meta)); c != -32012 {
		t.Errorf("run used after its end: %d", c)
	}
}

// The budget API: only a tenant admin sets a limit, only downwards, only in the own environment.
func TestAgentBudgetAbuse(t *testing.T) {
	rt := startRelease(t)
	seed := make([]byte, ed25519.SeedSize) // startRelease's release key
	seed[0] = 7
	const keyID = "release:2026-12"
	priv := ed25519.NewKeyFromSeed(seed)
	reg := &agents.Registry{DB: rt.db.App, Keys: signing.Keyring{keyID: signing.Ed25519Public(priv.Public().(ed25519.PublicKey))}}
	for _, env := range []string{"dev", "prod"} {
		ctx := regtest.Ctx(rt.tenants["acme"][0], rt.envs["acme/"+env], env, "seed", "tenant_admin")
		if err := tenancy.WithTx(ctx, rt.db.App, func(tx pgx.Tx) error {
			return reg.RegisterTx(ctx, tx, []byte(regtest.ExternalAgent("refunds")), agents.Source{
				Pack: "p", CommitSHA: strings.Repeat("c", 40), BundleDigest: "sha256:" + strings.Repeat("b", 64),
			}, keyID, signing.Ed25519Private(priv))
		}); err != nil {
			t.Fatal(err)
		}
	}
	const path, low = "/v1/agents/refunds/budget", `{"limit_micro_usd":5}`
	admin := rt.as("acme", "dev", "ann", "mfa", "tenant_admin")
	for name, r := range map[string]reply{
		"no token":        rt.send("PUT", path, "", "application/json", low, nil),
		"the agent":       rt.as("acme", "dev", "svc-refunds", "", "agent_client")("PUT", path, low),
		"release manager": rt.as("acme", "dev", "rm", "mfa", "release_manager")("PUT", path, low),
		"prod, no MFA":    rt.as("acme", "prod", "ann", "pwd", "tenant_admin")("PUT", path, low),
		"other tenant":    rt.as("globex", "dev", "eve", "mfa", "tenant_admin")("PUT", path, low),
		"over the review": admin("PUT", path, `{"limit_micro_usd":1000001}`),
		"negative":        admin("PUT", path, `{"limit_micro_usd":-1}`),
		"overflow":        admin("PUT", path, `{"limit_micro_usd":9223372036854775808}`),
		"no limit":        admin("PUT", path, `{}`),
		"extra field":     admin("PUT", path, `{"limit_micro_usd":5,"environment_id":"x"}`),
		"injection":       admin("PUT", "/v1/agents/x'%20OR%201=1--/budget", low),
		"foreign read":    rt.as("globex", "dev", "eve", "mfa", "tenant_admin")("GET", path, ""),
	} {
		if r.status < 400 || r.status >= 500 {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := admin("PUT", path, low); r.status != 200 || !strings.Contains(r.body, `"limit_micro_usd":5`) {
		t.Fatalf("lowering: %d %s", r.status, r.body)
	}
	if r := rt.as("acme", "prod", "ann", "mfa", "tenant_admin")("GET", path, ""); r.status != 200 || !strings.Contains(r.body, `"limit_micro_usd":1000000`) {
		t.Errorf("a dev limit changed prod: %d %s", r.status, r.body)
	}
}
