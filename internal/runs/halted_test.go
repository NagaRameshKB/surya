package runs_test

import (
	"errors"
	"testing"

	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// D1: only the caller's own working client run can be ended as halted; afterwards Check answers
// halted with scope run, never working again, and the run cannot be finished as completed.
func TestHaltedRunsStayHalted(t *testing.T) {
	e := newEnv(t)
	bot, other := e.as("dev", "agent:weather", "agent_client"), e.as("dev", "agent:other", "agent_client")
	r, err := e.st.Register(bot, "weather-assistant", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Check(bot, r.ID); err != nil { // cached as working
		t.Fatal(err)
	}
	for _, id := range []string{r.ID, "x"} {
		if err := e.st.Halted(other, id, "run"); !errors.Is(err, runs.ErrNotFound) {
			t.Fatalf("someone else ended %s: %v", id, err)
		}
	}
	if err := e.st.Halted(bot, r.ID, "platform"); err != nil {
		t.Fatal(err)
	}
	err = e.st.Check(bot, r.ID)
	if !errors.Is(err, runs.ErrHalted) || killswitch.Scope(err) != killswitch.ScopeRun {
		t.Fatalf("check after the halt: %v (scope %q)", err, killswitch.Scope(err))
	}
	if err := e.st.Check(other, r.ID); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("someone else learned of the halted run: %v", err)
	}
	if err := e.st.Finish(bot, r.ID, false); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("halted run finished: %v", err)
	}
	if err := e.st.Halted(bot, r.ID, "run"); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("halted twice: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE id = $1 AND state = $2
		AND detail = 'halted by the kill switch (platform)' AND finished_at IS NOT NULL`, r.ID, runs.StateHalted); n != 1 {
		t.Fatalf("run row not halted: %d", n)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'run.finish'
		AND payload::json->>'state' = $1 AND payload::json->>'scope' = 'platform'`, runs.StateHalted); n != 1 {
		t.Fatalf("halt audited %d times", n)
	}
}
