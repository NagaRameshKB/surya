package runs_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

func limited(name string) authz.Agent {
	return authz.Agent{Registration: "required", Name: name, External: true, MaxRun: time.Hour, MaxToolCalls: 5}
}

// started registers a run of agent w and returns its id and the context of a call in it.
func (e *env) started(t *testing.T) (string, context.Context) {
	t.Helper()
	bot := e.as("dev", "svc", "agent_client")
	r, err := e.st.Register(bot, "w", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	return r.ID, tenancy.WithRun(bot, r.ID)
}

func TestToolCallLimitEndsTheRun(t *testing.T) {
	e := newEnv(t)
	id, ctx := e.started(t)
	w := limited("w")
	if err := e.st.Check(ctx, id); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var passed atomic.Int64
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.st.CountTool(ctx, w) == nil {
				passed.Add(1)
			}
		}()
	}
	wg.Wait()
	if passed.Load() != 5 {
		t.Fatalf("%d of 5 allowed calls passed", passed.Load())
	}
	if err := e.st.Live(ctx, w, 0); err != nil {
		t.Fatalf("model calls go on after the last tool call: %v", err)
	}
	if err := e.st.CountTool(ctx, w); !errors.Is(err, runs.ErrOver) {
		t.Fatalf("call 6 of 5: %v", err)
	}
	// Over is over, for model calls too, and this replica's cache does not keep the run alive.
	if err := e.st.Live(ctx, w, 0); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("after the end: %v", err)
	}
	if err := e.st.Check(ctx, id); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("still cached: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE id = $1 AND state = 'TASK_STATE_FAILED' AND finished_at IS NOT NULL
		AND detail = 'max_tool_calls (5) reached' AND tool_calls = 5`, id); n != 1 {
		t.Fatal("the run does not say why it ended")
	}
	if n := e.count(t, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'run.limit'`); n != 1 {
		t.Fatalf("%d audit records", n)
	}
}

func TestRunMinutesEndTheRun(t *testing.T) {
	e := newEnv(t)
	id, ctx := e.started(t)
	w := limited("w")
	e.clock = e.clock.Add(time.Hour - time.Second)
	if err := e.st.Live(ctx, w, 0); err != nil {
		t.Fatalf("within the hour: %v", err)
	}
	if err := e.st.Check(ctx, id); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(time.Second) // well within the cache window of Check
	if err := e.st.Live(ctx, w, 0); !errors.Is(err, runs.ErrOver) {
		t.Fatalf("after an hour: %v", err)
	}
	if err := e.st.CountTool(ctx, w); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("after the end: %v", err)
	}
}

func TestLimitsRefuseInDoubt(t *testing.T) {
	e := newEnv(t)
	_, ctx := e.started(t)
	w := limited("w")
	if err := e.st.Live(ctx, w, 6); !errors.Is(err, runs.ErrOver) {
		t.Fatalf("no room for the call: %v", err)
	}
	_, ctx = e.started(t)
	for name, c := range map[string]struct {
		ctx  context.Context
		a    authz.Agent
		want error
	}{
		"no run":              {e.as("dev", "svc", "agent_client"), w, runs.ErrNotFound},
		"another agent's run": {ctx, limited("x"), runs.ErrNotFound},
		"another environment": {tenancy.WithRun(e.as("prod", "svc", "agent_client"), tenancy.RunFrom(ctx)), w, runs.ErrNotFound},
		"no caller":           {context.Background(), w, runs.ErrForbidden},
	} {
		if err := e.st.CountTool(c.ctx, c.a); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := e.st.Live(ctx, authz.Agent{Registration: "required", Name: "w"}, 0); !errors.Is(err, runs.ErrOver) {
		t.Errorf("a record without limits: %v", err)
	}
	e.db.App.Close()
	if err := e.st.Live(ctx, w, 0); !errors.Is(err, runs.ErrUnavailable) {
		t.Errorf("outage: %v", err)
	}
	w.Registration = "report"
	if err := e.st.Live(context.Background(), w, 0); err != nil {
		t.Errorf("a report environment has no limits: %v", err)
	}
}
