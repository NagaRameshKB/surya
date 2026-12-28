package mcpgw_test

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// An approval is spent only in the run it was asked for: a client that leaves the run out, or
// names another run of its own, cannot carry out a call that the halt of its run stopped.
func TestApprovalStaysWithItsRun(t *testing.T) {
	f := newFx(t)
	h := newHalter()
	f.gw.Halt = h
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st := &runs.Store{DB: f.db.App, Authz: az, Halt: openPlane{}, Governor: openPlane{}}
	f.gw.Runs = st
	bot, bob := f.ctx("dev", "agent:w", "", "agent_client"), f.ctx("dev", "bob", "pwd", "hitl_reviewer")
	register := func() string {
		t.Helper()
		r, err := st.Register(bot, "w", "", runs.Launch{})
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	call := func(run, approval string) rpcOut {
		m := map[string]any{"arguments": map[string]any{"service": "checkout"}}
		if run != "" {
			m["_meta.dev.surya/runId"] = run
		}
		if approval != "" {
			m["_meta.dev.surya/approvalId"] = approval
		}
		return f.send(bot, "demo-ops", "tools/call", "restart_service", m, nil)
	}
	approved := func(run string) string {
		t.Helper()
		id, _ := call(run, "").Error.Data["approvalId"].(string)
		if _, err := f.appr.Decide(bob, id, true, "ok"); err != nil {
			t.Fatal(err)
		}
		return id
	}
	halted, other := register(), register()
	id := approved(halted)
	h.halt(halted)
	for name, c := range map[string]struct {
		run  string
		code int
	}{"halted run": {halted, -32014}, "no run": {"", -32010}, "another run": {other, -32010}} {
		if o := call(c.run, id); o.code() != c.code || f.up.calls != 0 {
			t.Errorf("%s: code %d, want %d; %d upstream calls", name, o.code(), c.code, f.up.calls)
		}
	}
	// Nor the other way round: an approval given outside any run is not spent in one.
	if o := call(other, approved("")); o.code() != -32010 || f.up.calls != 0 {
		t.Errorf("approval without a run spent in one: %d, %d upstream calls", o.code(), f.up.calls)
	}
	if o := call(other, approved(other)); o.code() != 0 || f.up.calls != 1 {
		t.Fatalf("approval refused in its own run: %+v, %d upstream calls", o.Error, f.up.calls)
	}
}
