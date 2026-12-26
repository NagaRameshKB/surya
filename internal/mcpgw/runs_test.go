package mcpgw_test

import (
	"context"
	"errors"
	"testing"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// G1 of docs/design/client-adapters.md: a client names its run on every call; the gateway
// admits only the caller's own working client run and scopes halts and approvals to it.
func TestClientRunsAreCheckedAndScope(t *testing.T) {
	f := newFx(t)
	h := newHalter()
	f.gw.Halt = h
	call := func(ctx context.Context, tool, run string, extra map[string]any) rpcOut {
		m := map[string]any{"arguments": map[string]any{"service": "checkout"}, "_meta.dev.surya/runId": run}
		for k, v := range extra {
			m[k] = v
		}
		return f.send(ctx, "demo-ops", "tools/call", tool, m, nil)
	}
	bot := f.ctx("dev", "agent:w", "", "agent_client")
	const someRun = "11111111-2222-4333-8444-555555555555"
	if o := call(bot, "read_metrics", someRun, nil); o.code() != -32012 {
		t.Fatalf("run id accepted without a run registry: %+v", o.Error)
	}
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st := &runs.Store{DB: f.db.App, Authz: az, Halt: openPlane{}, Governor: openPlane{}}
	f.gw.Runs = st
	r, err := st.Register(bot, "w", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	if o := call(bot, "read_metrics", r.ID, nil); o.code() != 0 {
		t.Fatalf("own run refused: %+v", o.Error)
	}
	for name, ctx := range map[string]context.Context{
		"other subject":     f.ctx("dev", "agent:x", "", "agent_client"),
		"other environment": f.ctx("prod", "agent:w", "", "agent_client"),
	} {
		if o := call(ctx, "read_metrics", r.ID, nil); o.code() != -32012 {
			t.Errorf("%s used the run: %+v", name, o.Error)
		}
	}
	if o := call(bot, "read_metrics", someRun, nil); o.code() != -32012 {
		t.Fatalf("unregistered run accepted: %+v", o.Error)
	}
	// An agent_client cannot claim to act for a human: onBehalfOf is ignored, the run checked.
	if o := call(bot, "read_metrics", someRun, map[string]any{"_meta.dev.surya/onBehalfOf": "alice"}); o.code() != -32012 {
		t.Fatalf("onBehalfOf from an agent_client: %+v", o.Error)
	}
	// A gated call's approval names the run, so the requester can wait on it (G3).
	o := call(bot, "restart_service", r.ID, nil)
	if o.code() != -32010 {
		t.Fatalf("write not paused: %+v", o.Error)
	}
	if st, err := f.appr.StatusOf(bot, r.ID, o.Error.Data["approvalId"].(string), 0); err != nil || st.Status != "pending" {
		t.Fatalf("approval not bound to the run: %+v %v", st, err)
	}
	if again := call(bot, "restart_service", r.ID, nil); again.Error.Data["approvalId"] != o.Error.Data["approvalId"] {
		t.Fatalf("repeat opened a second approval: %v", again.Error.Data)
	}
	// A run halt reaches the client run.
	h.halt(r.ID)
	if o := call(bot, "read_metrics", r.ID, nil); o.code() != -32014 {
		t.Fatalf("halted client run called a tool: %+v", o.Error)
	}
	if err := st.Finish(bot, r.ID, false); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("a halted run was finished again: %v", err)
	}
	done, err := st.Register(bot, "w", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Finish(bot, done.ID, false); err != nil {
		t.Fatal(err)
	}
	if o := call(bot, "read_metrics", done.ID, nil); o.code() != -32012 {
		t.Fatalf("finished run accepted: %+v", o.Error)
	}
	f.gw.Runs = downRuns{}
	if o := call(bot, "read_metrics", someRun, nil); o.code() != -32013 || f.up.calls != 1 {
		t.Fatalf("run registry outage must fail closed: %+v (upstream calls %d)", o.Error, f.up.calls)
	}
}

type downRuns struct{}

func (downRuns) Check(context.Context, string) error { return runs.ErrUnavailable }

func (downRuns) Halted(context.Context, string, string) error { return runs.ErrUnavailable }

func (downRuns) Live(context.Context, authz.Agent, int) error { return runs.ErrUnavailable }

func (downRuns) CountTool(context.Context, authz.Agent) error { return runs.ErrUnavailable }

func (downRuns) Evaluating(context.Context) (runs.Evaluation, error) {
	return runs.Evaluation{}, runs.ErrUnavailable
}

func (downRuns) Note(context.Context, string, string) error { return runs.ErrUnavailable }

type openPlane struct{}

func (openPlane) Halted(context.Context) error { return nil }

func (openPlane) Check(context.Context, suryav1.TelemetryKind, string, string, string, []string) error {
	return nil
}
