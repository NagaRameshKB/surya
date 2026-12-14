package orchestrator

import (
	"context"
	"errors"
	"testing"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type fakeWF struct {
	inputs   map[string]*suryav1.AgentRunInput
	started  []string
	canceled []string
	signals  []HITLDecision
}

func (f *fakeWF) ExecuteWorkflow(_ context.Context, o client.StartWorkflowOptions, wf any, args ...any) (client.WorkflowRun, error) {
	f.started = append(f.started, o.ID+"@"+o.TaskQueue+":"+wf.(string))
	if f.inputs == nil {
		f.inputs = map[string]*suryav1.AgentRunInput{}
	}
	f.inputs[o.ID] = args[0].(*suryav1.AgentRunInput)
	return nil, nil
}

func (f *fakeWF) CancelWorkflow(_ context.Context, id, _ string) error {
	f.canceled = append(f.canceled, id)
	return nil
}

func (f *fakeWF) DescribeWorkflowExecution(_ context.Context, id, _ string) (*workflowservice.DescribeWorkflowExecutionResponse, error) {
	in, ok := f.inputs[id]
	if !ok {
		return nil, errors.New("workflow not found")
	}
	return Described(in), nil
}

func (f *fakeWF) SignalWorkflow(_ context.Context, id, _, sig string, arg any) error {
	f.signals = append(f.signals, arg.(HITLDecision))
	return nil
}

const (
	tenantA = "11111111-1111-4111-8111-111111111111"
	tenantB = "33333333-3333-4333-8333-333333333333"
	envE    = "22222222-2222-4222-8222-222222222222"
	envF    = "44444444-4444-4444-8444-444444444444"
)

func scoped(tenant, env string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{Issuer: "i", Subject: "s", TenantID: tenant, EnvironmentID: env, EnvKind: "dev"})
}

func TestRunsGlue(t *testing.T) {
	f := &fakeWF{}
	r := Runs{C: f}
	if err := r.Start(context.Background(), &suryav1.AgentRunInput{RunId: "t1", TenantId: tenantA, EnvironmentId: envE}); err != nil {
		t.Fatal(err)
	}
	if err := r.Cancel(scoped(tenantA, envE), "t1"); err != nil {
		t.Fatal(err)
	}
	r.Signal(scoped(tenantA, envE), hitl.Approval{ID: "a1", RunID: "t1", Status: "approved"})
	if f.started[0] != "t1@surya-agent-runs:AgentRun" || f.canceled[0] != "t1" ||
		f.signals[0] != (HITLDecision{ApprovalID: "a1", Approved: true}) {
		t.Fatalf("%+v", f)
	}
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	Register(env, Workflows{}, &Activities{})
}

// A run id names a workflow globally, so a halt or a decision in one tenant or environment
// must not cancel or signal another's run (run halt scope advisory, L6).
func TestRunsStayInTheirScope(t *testing.T) {
	f := &fakeWF{}
	r := Runs{C: f}
	_ = r.Start(context.Background(), &suryav1.AgentRunInput{RunId: "t1", TenantId: tenantA, EnvironmentId: envE})
	for name, ctx := range map[string]context.Context{
		"other tenant": scoped(tenantB, envE), "other env": scoped(tenantA, envF), "no principal": context.Background(),
	} {
		if err := r.Cancel(ctx, "t1"); err == nil {
			t.Errorf("%s cancelled the run", name)
		}
		r.Signal(ctx, hitl.Approval{ID: "a1", RunID: "t1", Status: "approved"})
	}
	if err := r.Cancel(scoped(tenantA, envE), "missing"); err == nil {
		t.Error("unknown run cancelled")
	}
	if len(f.canceled)+len(f.signals) != 0 {
		t.Fatalf("out-of-scope effects: %+v", f)
	}
	if err := r.Cancel(scoped(tenantB, envE), "t1"); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("want ErrOutOfScope: %v", err)
	}
	// A global halt still cancels every listed run, memo-less ones (no scope) included.
	_ = r.Start(context.Background(), &suryav1.AgentRunInput{RunId: "t2"})
	e := killswitch.Enforcer{Fx: killswitch.Effects{
		CancelRun: r.Cancel,
		OpenRuns: func(context.Context) ([]killswitch.RunRef, error) {
			return []killswitch.RunRef{{RunID: "t2"}, {TenantID: tenantA, EnvironmentID: envE, RunID: "t1"}}, nil
		},
	}}
	if err := e.HaltAll(context.Background()); err != nil || len(f.canceled) != 2 {
		t.Fatalf("global halt: %v %v", f.canceled, err)
	}
}
