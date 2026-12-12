package orchestrator

import (
	"context"
	"testing"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
)

type fakeWF struct {
	started  []string
	canceled []string
	signals  []HITLDecision
}

func (f *fakeWF) ExecuteWorkflow(_ context.Context, o client.StartWorkflowOptions, wf any, _ ...any) (client.WorkflowRun, error) {
	f.started = append(f.started, o.ID+"@"+o.TaskQueue+":"+wf.(string))
	return nil, nil
}

func (f *fakeWF) CancelWorkflow(_ context.Context, id, _ string) error {
	f.canceled = append(f.canceled, id)
	return nil
}

func (f *fakeWF) SignalWorkflow(_ context.Context, id, _, sig string, arg any) error {
	f.signals = append(f.signals, arg.(HITLDecision))
	return nil
}

func TestRunsGlue(t *testing.T) {
	f := &fakeWF{}
	r := Runs{C: f}
	if err := r.Start(context.Background(), &suryav1.AgentRunInput{RunId: "t1"}); err != nil {
		t.Fatal(err)
	}
	_ = r.Cancel(context.Background(), "t1")
	r.Signal(context.Background(), hitl.Approval{ID: "a1", RunID: "t1", Status: "approved"})
	if f.started[0] != "t1@surya-agent-runs:AgentRun" || f.canceled[0] != "t1" ||
		f.signals[0] != (HITLDecision{ApprovalID: "a1", Approved: true}) {
		t.Fatalf("%+v", f)
	}
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	Register(env, Workflows{}, &Activities{})
}
