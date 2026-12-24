package runs_test

import (
	"context"
	"errors"
	"testing"

	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Resuming an agent ends the runs it had: each is halted first, then closed with an audit record.
func TestEndAllEndsOnlyThatAgentsOpenRuns(t *testing.T) {
	e := newEnv(t)
	first, _ := e.started(t)
	second, ctx := e.started(t)
	if err := e.st.Finish(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	other, err := e.st.Register(e.as("dev", "svc2", "agent_client"), "v", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	admin := e.as("dev", "ann", "operator")
	if err := e.st.EndAll(admin, "w", func(string) error { return errors.New("nats down") }); err == nil {
		t.Fatal("a run that could not be halted was skipped")
	}
	if ids, err := e.st.Open(admin, "w"); err != nil || len(ids) != 1 || ids[0] != second {
		t.Fatalf("open runs %v %v", ids, err)
	}
	var halted []string
	if err := e.st.EndAll(admin, "w", func(id string) error { halted = append(halted, id); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(halted) != 1 || halted[0] != second {
		t.Fatalf("halted %v, want %s", halted, second)
	}
	if err := e.st.Live(tenancy.WithRun(ctx, second), limited("w"), 0); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("the old run goes on: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE id = $1 AND state = 'TASK_STATE_FAILED' AND detail = 'the agent was stopped'`, second); n != 1 {
		t.Fatal("the run does not say why it ended")
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE id = $1 AND finished_at IS NULL`, other.ID); n != 1 {
		t.Fatal("another agent's run was ended")
	}
	if n := e.count(t, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'run.finish'`); n != 2 {
		t.Fatalf("%d run.finish records, want 2", n)
	}
}

func TestStoppedAgentRegistersNoRun(t *testing.T) {
	e := newEnv(t)
	e.st.Halt = stopped("w")
	bot := e.as("dev", "svc", "agent_client")
	if _, err := e.st.Register(bot, "w", "", runs.Launch{}); !errors.Is(err, runs.ErrHalted) {
		t.Fatalf("stopped agent: %v", err)
	}
	if _, err := e.st.Register(bot, "v", "", runs.Launch{}); err != nil {
		t.Fatalf("another agent: %v", err)
	}
}

// stopped is a kill switch that stopped one agent.
type stopped string

func (s stopped) Halted(ctx context.Context) error {
	if tenancy.AgentFrom(ctx) == string(s) {
		return errors.New("stopped")
	}
	return nil
}
