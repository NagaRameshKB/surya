//go:build chaos

package chaos

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
)

// A gateway that cannot read a run's limits or an agent's budget serves nothing on a guess, and
// the limits still hold when PostgreSQL returns.
func TestPostgresOutageAgentLimits(t *testing.T) {
	keys, priv := regtest.Keys(t)
	gw := startGW(t, func(c *gwconfig.Config, _ string) {
		c.PromptKeys = map[string]string{regtest.KeyID: keys[regtest.KeyID].String()}
	})
	reg, admin := &agents.Registry{DB: gw.db.App, Keys: keys}, regtest.Ctx(gw.tid, gw.env, "dev", "admin", "tenant_admin")
	regtest.RegisterAgent(t, admin, reg, priv, "p", regtest.ExternalAgent("refunds"))
	regtest.BindLogin(t, admin, reg, priv, "refunds", gw.is.URL, "svc")
	gw.db.RequireRegistration(t, gw.env)
	const run = "11111111-2222-4333-8444-555555555555"
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := gw.db.Admin.Exec(context.Background(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent, requested_by, state, kind)
		VALUES ($1, $2, $3, 'refunds', 'svc', 'TASK_STATE_WORKING', 'client')`, gw.tid, gw.env, run)
	call := func() reply { return gw.chatAs("svc", "agent_client", map[string]string{"X-Surya-Run-Id": run}) }
	if r := call(); !answered(r) {
		t.Fatalf("baseline: %d %s", r.status, r.body)
	}
	served := gw.model.calls.Load()
	gw.pg.cut() // login, setting and run are all cached at this moment
	for range 3 {
		if r := call(); r.status != 503 {
			t.Fatalf("limits unreadable: %d %s", r.status, r.body)
		}
	}
	if n := gw.model.calls.Load() - served; n != 0 {
		t.Fatalf("%d calls reached the model without a budget check", n)
	}
	exec(`UPDATE surya.agent_runs SET started_at = now() - interval '61 minutes'`)
	gw.pg.restore()
	waitFor(t, "the run to be over", func() bool { return call().status == 403 })
	if n := gw.model.calls.Load() - served; n != 0 {
		t.Fatalf("%d calls reached the model after the run's time", n)
	}
}
