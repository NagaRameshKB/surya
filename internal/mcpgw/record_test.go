package mcpgw_test

import (
	"context"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// limitsDown is a run registry that confirms runs but cannot read their limits.
type limitsDown struct{ *runs.Store }

func (limitsDown) Live(context.Context, authz.Agent, int) error { return runs.ErrUnavailable }

// A registered agent sees and calls only the tools of its record, in a run, and a tool its
// record marks force_hitl waits for a person even if the tool itself does not.
func TestAgentIsHeldToItsRecord(t *testing.T) {
	f := newFx(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := authz.Agent{
		Registration: "required", Name: "watcher", External: true, Version: "v1",
		Tools: []string{"demo-ops/read_metrics"}, ForceHITL: map[string]bool{}, MaxRun: time.Hour, MaxToolCalls: 1,
	}
	az.Agents = func(context.Context) (authz.Agent, error) { return a, nil }
	st := &runs.Store{DB: f.db.App, Authz: az, Halt: openPlane{}, Governor: openPlane{}}
	f.gw.Authz, f.gw.Runs = az, st
	bot := f.ctx("dev", "svc", "", "agent_client")
	r, err := st.Register(bot, "", "v1", runs.Launch{Mode: runs.LaunchService})
	if err != nil {
		t.Fatal(err)
	}
	call := func(tool, run string) rpcOut {
		m := map[string]any{"arguments": map[string]any{"service": "checkout"}}
		if run != "" {
			m["_meta.dev.surya/runId"] = run
		}
		return f.send(bot, "demo-ops", "tools/call", tool, m, nil)
	}
	listed := func() int {
		o := f.send(bot, "demo-ops", "tools/list", "", nil, nil)
		ts, _ := o.Result["tools"].([]any)
		return len(ts)
	}
	if n := listed(); n != 1 {
		t.Fatalf("%d tools listed, the record has one", n)
	}
	if o := call("restart_service", r.ID); o.code() != -32012 {
		t.Fatalf("a tool outside the record: %+v", o.Error)
	}
	if o := call("read_metrics", ""); o.code() != -32012 || f.up.calls != 0 {
		t.Fatalf("a call without a run: %+v, %d upstream calls", o.Error, f.up.calls)
	}
	if o := call("read_metrics", r.ID); o.code() != 0 {
		t.Fatalf("a recorded tool: %+v", o.Error)
	}
	a.ForceHITL, a.MaxToolCalls = map[string]bool{"demo-ops/read_metrics": true}, 2
	if o := call("read_metrics", r.ID); o.code() != -32010 || f.up.calls != 1 {
		t.Fatalf("force_hitl ignored: %+v", o.Error)
	}
	// The record's limit ends the run, and nobody is asked to approve a call it cannot make.
	a.MaxToolCalls = 1
	for _, a.ForceHITL = range []map[string]bool{{"demo-ops/read_metrics": true}, nil} {
		if r, err = st.Register(bot, "", "v1", runs.Launch{Mode: runs.LaunchService}); err != nil {
			t.Fatal(err)
		}
		if err := st.CountTool(tenancy.WithRun(bot, r.ID), a); err != nil {
			t.Fatal(err)
		}
		o := call("read_metrics", r.ID)
		if o.code() != -32014 || o.Error.Data["scope"] != "run" || f.up.calls != 1 {
			t.Fatalf("over max_tool_calls: %+v, %d upstream calls", o.Error, f.up.calls)
		}
		if o := call("read_metrics", r.ID); o.code() != -32012 {
			t.Fatalf("a call after the end: %+v", o.Error)
		}
	}
	// A tool of another pack is refused, and not listed, once it is not the one reviewed.
	tool, err := f.gw.Registry.Lookup(bot, "demo-ops/read_metrics")
	if err != nil {
		t.Fatal(err)
	}
	a.ForceHITL, a.MaxToolCalls = nil, 9
	seen := tool.Reviewed()
	for _, c := range []struct {
		digest, mode string
		code, listed int
	}{
		{seen.InterfaceSHA256, "read", 0, 1}, {seen.InterfaceSHA256, "write", -32012, 0}, {"other", "read", -32012, 0},
	} {
		was := seen
		was.InterfaceSHA256, was.AccessMode = c.digest, c.mode
		a.Reviewed = map[string]contracts.ReviewedTool{"demo-ops/read_metrics": was}
		if r, err = st.Register(bot, "", "v1", runs.Launch{Mode: runs.LaunchService}); err != nil {
			t.Fatal(err)
		}
		if o := call("read_metrics", r.ID); o.code() != c.code || listed() != c.listed {
			t.Fatalf("%+v: %+v, %d listed", c, o.Error, listed())
		}
	}
	a.Reviewed = nil
	f.gw.Runs = limitsDown{st}
	if r, err = st.Register(bot, "", "v1", runs.Launch{Mode: runs.LaunchService}); err != nil {
		t.Fatal(err)
	}
	if o := call("read_metrics", r.ID); o.code() != -32013 || f.up.calls != 2 {
		t.Fatalf("limits unreadable: %+v", o.Error)
	}
	f.gw.Runs = st
	a.ForceHITL, a.Registration = nil, "report"
	if n := listed(); n != 2 {
		t.Fatalf("report environment lists %d tools", n)
	}
	if o := call("read_metrics", ""); o.code() != 0 {
		t.Fatalf("report environment: %+v", o.Error)
	}
}
