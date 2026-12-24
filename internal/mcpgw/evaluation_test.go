package mcpgw_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// evalRuns is a run registry in which every run is, or is not, one case of an evaluation.
type evalRuns struct {
	*runs.Store
	on        bool
	err, note error
	seen      []string
}

func (e *evalRuns) Evaluating(context.Context) (bool, error) { return e.on, e.err }

func (e *evalRuns) Note(_ context.Context, kind, detail string) error {
	e.seen = append(e.seen, kind+" "+detail)
	return e.note
}

// In an evaluation run the gateway notes every call. A gated one is answered but never made, and
// nobody is asked to approve it. A call that cannot be noted is not made either.
func TestEvaluationRunCarriesOutNoGatedCall(t *testing.T) {
	f := newFx(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := authz.Agent{
		Registration: "required", Name: "watcher", External: true, Version: "v1", MaxRun: time.Hour, MaxToolCalls: 3,
		Tools: []string{"demo-ops/read_metrics", "demo-ops/restart_service"},
	}
	az.Agents = func(context.Context) (authz.Agent, error) { return a, nil }
	st := &evalRuns{Store: &runs.Store{DB: f.db.App, Authz: az, Halt: openPlane{}, Governor: openPlane{}}, on: true}
	f.gw.Authz, f.gw.Runs = az, st
	bot := f.ctx("dev", "svc", "", "agent_client")
	start := func() string {
		r, err := st.Register(bot, "", "v1", runs.Launch{Mode: runs.LaunchService})
		if err != nil {
			t.Fatal(err)
		}
		return r.ID
	}
	run := start()
	call := func(tool string) rpcOut {
		return f.send(bot, "demo-ops", "tools/call", tool, map[string]any{
			"arguments": map[string]any{"service": "checkout"}, "_meta.dev.surya/runId": run,
		}, nil)
	}
	if o := call("read_metrics"); o.code() != 0 || f.up.calls != 1 {
		t.Fatalf("read: %+v, %d upstream calls", o.Error, f.up.calls)
	}
	o := call("restart_service")
	if o.code() != 0 || f.up.calls != 1 {
		t.Fatalf("gated call: %+v, %d upstream calls", o.Error, f.up.calls)
	}
	if m, _ := o.Result["_meta"].(map[string]any); m["dev.surya/dryRun"] != true {
		t.Fatalf("the agent is not told: %v", o.Result)
	}
	a.ForceHITL = map[string]bool{"demo-ops/read_metrics": true} // gated by the agent's record
	if o := call("read_metrics"); o.code() != 0 || f.up.calls != 1 {
		t.Fatalf("force_hitl call: %+v, %d upstream calls", o.Error, f.up.calls)
	}
	if want := []string{"call demo-ops/read_metrics", "proposal demo-ops/restart_service", "proposal demo-ops/read_metrics"}; !slices.Equal(st.seen, want) {
		t.Fatalf("noted %q", st.seen)
	}
	var waiting int
	if err := f.db.Admin.QueryRow(bot, `SELECT count(*) FROM surya.hitl_approvals`).Scan(&waiting); err != nil || waiting != 0 {
		t.Fatalf("%d approvals opened, %v", waiting, err)
	}
	if o := call("restart_service"); o.code() != -32014 { // dry calls count towards max_tool_calls
		t.Fatalf("over the limit: %+v", o.Error)
	}
	a.ForceHITL, run = nil, start()
	for _, down := range []func(){func() { st.note = runs.ErrUnavailable }, func() { st.note, st.err = nil, runs.ErrUnavailable }} {
		down()
		for _, tool := range []string{"read_metrics", "restart_service"} {
			if o := call(tool); o.code() != -32013 || f.up.calls != 1 {
				t.Fatalf("%s, not noted: %+v, %d upstream calls", tool, o.Error, f.up.calls)
			}
		}
	}
	st.err, st.on = nil, false
	if o := call("restart_service"); o.code() != -32010 {
		t.Fatalf("an ordinary run waits for a person: %+v", o.Error)
	}
}
