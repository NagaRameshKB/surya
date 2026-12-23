package mcpgw_test

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
)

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
		Tools: []string{"demo-ops/read_metrics"}, ForceHITL: map[string]bool{},
	}
	az.Agents = func(context.Context) (authz.Agent, error) { return a, nil }
	st := &runs.Store{DB: f.db.App, Authz: az, Halt: openPlane{}, Governor: openPlane{}}
	f.gw.Authz, f.gw.Runs = az, st
	bot := f.ctx("dev", "svc", "", "agent_client")
	r, err := st.Register(bot, "", "v1")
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
	a.ForceHITL = map[string]bool{"demo-ops/read_metrics": true}
	if o := call("read_metrics", r.ID); o.code() != -32010 || f.up.calls != 1 {
		t.Fatalf("force_hitl ignored: %+v", o.Error)
	}
	a.ForceHITL, a.Registration = nil, "report"
	if n := listed(); n != 2 {
		t.Fatalf("report environment lists %d tools", n)
	}
	if o := call("read_metrics", ""); o.code() != 0 {
		t.Fatalf("report environment: %+v", o.Error)
	}
}
