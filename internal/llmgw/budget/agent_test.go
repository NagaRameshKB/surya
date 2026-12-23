package budget

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// agentRow gives name a registry row in ctx's environment; budgets refer to it.
func agentRow(t *testing.T, db *testpg.DB, ctx context.Context, name string) {
	t.Helper()
	p, _ := tenancy.From(ctx)
	if _, err := db.Admin.Exec(context.Background(), `INSERT INTO surya.agent_registry (tenant_id, environment_id, name, pack_name,
		commit_sha, bundle_digest, record, key_id, signature) VALUES ($1, $2, $3, 'p', repeat('c', 40), 'sha256:' || repeat('d', 64),
		'{}', 'k', decode(repeat('00', 64), 'hex'))`, p.TenantID, p.EnvironmentID, name); err != nil {
		t.Fatal(err)
	}
}

func lower(t *testing.T, db *testpg.DB, ctx context.Context, name string, limit int64) {
	t.Helper()
	p, _ := tenancy.From(ctx)
	if _, err := db.Admin.Exec(context.Background(), `INSERT INTO surya.agent_budget_limits (tenant_id, environment_id, agent,
		limit_micro_usd, set_by) VALUES ($1, $2, $3, $4, 'ann') ON CONFLICT (tenant_id, environment_id, agent)
		DO UPDATE SET limit_micro_usd = $4`, p.TenantID, p.EnvironmentID, name, limit); err != nil {
		t.Fatal(err)
	}
}

func TestAgentMonth(t *testing.T) {
	db, dev, _ := setup(t)
	now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	l := &Ledger{DB: db.App, Now: func() time.Time { return now }}
	if err := l.SetLimit(dev, 10_000); err != nil {
		t.Fatal(err)
	}
	agentRow(t, db, dev, "a")
	agentRow(t, db, dev, "b")
	a, b := Agent{Name: "a", MonthLimit: 1000, RunLimit: 1000}, Agent{Name: "b", MonthLimit: 1000, RunLimit: 1000}
	room := func(who Agent, want int64) {
		t.Helper()
		if h, err := l.Headroom(dev, who); err != nil || h != want {
			t.Fatalf("headroom of %q: %d %v, want %d", who.Name, h, err, want)
		}
	}
	room(a, 1000)
	r, err := l.Reserve(dev, 900, a)
	if err != nil {
		t.Fatal(err)
	}
	room(a, 100)
	if _, err := l.Reserve(dev, 200, a); !errors.Is(err, ErrAgentCap) || !errors.Is(err, ErrExhausted) {
		t.Fatalf("over the agent's month: %v", err)
	}
	if err := l.Settle(dev, r, 300); err != nil {
		t.Fatal(err)
	}
	room(a, 700)
	room(b, 1000)
	room(Agent{}, 9700) // a refused reservation holds nothing of the environment
	if _, err := l.Reserve(dev, 1000, b); err != nil {
		t.Fatalf("one agent's spend limits another: %v", err)
	}
	// A tenant admin's limit can lower the reviewed one, never raise it.
	lower(t, db, dev, "a", 400)
	room(a, 100)
	if _, err := l.Reserve(dev, 101, a); !errors.Is(err, ErrAgentCap) {
		t.Fatalf("over the lower limit: %v", err)
	}
	lower(t, db, dev, "a", 5000)
	room(a, 700)
	now = now.AddDate(0, 1, 0)
	room(a, 1000)
	for name, bad := range map[string]Agent{"no month limit": {Name: "a", RunLimit: 1}, "no run limit": {Name: "a", MonthLimit: 1}} {
		if _, err := l.Reserve(dev, 1, bad); !errors.Is(err, ErrNoBudget) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := l.Headroom(dev, bad); !errors.Is(err, ErrNoBudget) {
			t.Errorf("%s: headroom %v", name, err)
		}
	}
	// The environment's budget still applies on top.
	big := Agent{Name: "a", MonthLimit: 1_000_000, RunLimit: 1_000_000}
	lower(t, db, dev, "a", 1_000_000)
	room(big, 10_000)
	if _, err := l.Reserve(dev, 10_001, big); !errors.Is(err, ErrExhausted) || errors.Is(err, ErrAgentCap) {
		t.Fatalf("over the environment: %v", err)
	}
	room(big, 10_000)
}

func TestAgentRunLimit(t *testing.T) {
	db, dev, _ := setup(t)
	l := &Ledger{DB: db.App}
	if err := l.SetLimit(dev, 1_000_000); err != nil {
		t.Fatal(err)
	}
	agentRow(t, db, dev, "a")
	a, run := Agent{Name: "a", MonthLimit: 100_000, RunLimit: 500}, tenancy.WithRun(dev, "r")
	if _, err := l.Reserve(run, 400, a); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Reserve(run, 101, a); !errors.Is(err, ErrRunCap) {
		t.Fatalf("over the agent's run limit: %v", err)
	}
	if _, err := l.Reserve(tenancy.WithRun(dev, "r2"), 500, a); err != nil {
		t.Fatalf("another run: %v", err)
	}
	p, _ := tenancy.From(dev)
	if _, err := db.Admin.Exec(context.Background(), `UPDATE surya.environments SET per_run_budget_micro_usd = 50 WHERE id = $1`, p.EnvironmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Reserve(tenancy.WithRun(dev, "r3"), 51, a); !errors.Is(err, ErrRunCap) {
		t.Fatalf("the environment's smaller run cap: %v", err)
	}
}

// Concurrent runs of two agents: each agent gets exactly what its month allows, holds and
// settlements never deadlock, and the environment's total is the sum of both.
func TestConcurrentRunsNeverOverspendAnAgent(t *testing.T) {
	db, dev, _ := setup(t)
	l := &Ledger{DB: db.App}
	if err := l.SetLimit(dev, 1_000_000); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := map[string]int{}
	for _, name := range []string{"a", "b"} {
		agentRow(t, db, dev, name)
		for i := range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := l.Reserve(tenancy.WithRun(dev, name+string(rune('a'+i))), 100, Agent{Name: name, MonthLimit: 1000, RunLimit: 1000})
				if errors.Is(err, ErrAgentCap) {
					return
				}
				if err == nil {
					err = l.Settle(dev, r, 100)
				}
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				defer mu.Unlock()
				ok[name]++
			}()
		}
	}
	wg.Wait()
	if ok["a"] != 10 || ok["b"] != 10 {
		t.Fatalf("calls let through: %v, want 10 each", ok)
	}
	if h, err := l.Headroom(dev, Agent{}); err != nil || h != 1_000_000-2000 {
		t.Fatalf("environment headroom %d %v", h, err)
	}
}
