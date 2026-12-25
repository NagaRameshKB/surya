package mcpgw_test

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// D1 of docs/design/client-adapters.md: a halt is final. The gateway that refuses a client run's
// call because of the kill switch ends the run as halted, and every later call of that run gets
// the same terminal answer, also after a platform halt is lifted.
func TestHaltEndsClientRun(t *testing.T) {
	f := newFx(t)
	h := newHalter()
	f.gw.Halt = h
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st := &runs.Store{DB: f.db.App, Authz: az, Halt: openPlane{}, Governor: openPlane{}}
	f.gw.Runs = st
	bot := f.ctx("dev", "agent:w", "", "agent_client")
	call := func(run string) rpcOut {
		return f.send(bot, "demo-ops", "tools/call", "read_metrics",
			map[string]any{"arguments": map[string]any{"service": "checkout"}, "_meta.dev.surya/runId": run}, nil)
	}
	state := func(id string) (s, detail string) {
		if err := f.db.Admin.QueryRow(bot, `SELECT state, coalesce(detail, '') FROM surya.agent_runs WHERE id = $1`, id).Scan(&s, &detail); err != nil {
			t.Fatal(err)
		}
		return s, detail
	}
	for _, scope := range []string{"platform", "run"} {
		r, err := st.Register(bot, "w", "", runs.Launch{})
		if err != nil {
			t.Fatal(err)
		}
		if o := call(r.ID); o.code() != 0 {
			t.Fatalf("working run refused: %+v", o.Error)
		}
		key := map[string]string{"platform": "*", "run": r.ID}[scope]
		h.halt(key)
		if o := call(r.ID); o.code() != -32014 || o.Error.Data["scope"] != scope {
			t.Fatalf("%s halt: %+v", scope, o.Error)
		}
		if s, d := state(r.ID); s != runs.StateHalted || d != "halted by the kill switch ("+scope+")" {
			t.Fatalf("%s halt left the run %s (%q)", scope, s, d)
		}
		h.mu.Lock()
		delete(h.halted, key) // lifted: the run stays over
		h.mu.Unlock()
		if o := call(r.ID); o.code() != -32014 || o.Error.Data["scope"] != "run" {
			t.Fatalf("halted run after the %s halt was lifted: %+v", scope, o.Error)
		}
	}
	var n int
	if err := f.db.Admin.QueryRow(bot, `SELECT count(*) FROM surya.audit_records
		WHERE event_type = 'run.finish' AND payload::json->>'state' = $1`, runs.StateHalted).Scan(&n); err != nil || n != 2 {
		t.Fatalf("halted runs audited %d times (%v)", n, err)
	}
	// The record cannot be written: the call is refused all the same, and the run stays working.
	f.gw.Runs = haltDown{st}
	r, err := st.Register(bot, "w", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	h.halt(r.ID)
	if o := call(r.ID); o.code() != -32014 || o.Error.Data["scope"] != "run" {
		t.Fatalf("unrecorded halt: %+v", o.Error)
	}
	if s, _ := state(r.ID); s != runs.StateWorking {
		t.Fatalf("run %s", s)
	}
	f.gw.Runs = st
	// Another caller's halted run stays unknown to them.
	other := f.ctx("dev", "agent:x", "", "agent_client")
	r, err = st.Register(bot, "w", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	h.halt(r.ID)
	_ = call(r.ID)
	if o := f.send(other, "demo-ops", "tools/call", "read_metrics",
		map[string]any{"arguments": map[string]any{"service": "checkout"}, "_meta.dev.surya/runId": r.ID}, nil); o.code() != -32012 {
		t.Fatalf("someone else's halted run: %+v", o.Error)
	}
}

// haltDown is a run registry that confirms runs but cannot end them.
type haltDown struct{ *runs.Store }

func (haltDown) Halted(context.Context, string, string) error { return runs.ErrUnavailable }
