package orchestrator

import (
	"context"

	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
)

// WorkflowClient is the subset of client.Client used here (fakeable in tests).
type WorkflowClient interface {
	ExecuteWorkflow(ctx context.Context, o client.StartWorkflowOptions, wf any, args ...any) (client.WorkflowRun, error)
	CancelWorkflow(ctx context.Context, workflowID, runID string) error
	SignalWorkflow(ctx context.Context, workflowID, runID, signal string, arg any) error
	DescribeWorkflowExecution(ctx context.Context, workflowID, runID string) (*workflowservice.DescribeWorkflowExecutionResponse, error)
}

// Runs starts and cancels AgentRun workflows; the workflow id is the run (A2A task) id, so a
// duplicate start for the same task is rejected by Temporal.
type Runs struct{ C WorkflowClient }

// Start begins a run.
func (r Runs) Start(ctx context.Context, in *suryav1.AgentRunInput) error {
	_, err := r.C.ExecuteWorkflow(ctx, client.StartWorkflowOptions{
		ID: in.GetRunId(), TaskQueue: TaskQueue, Memo: Memo(in),
	}, WorkflowName, in)
	return err
}

// Cancel requests cancellation of a run.
func (r Runs) Cancel(ctx context.Context, runID string) error {
	if err := r.inScope(ctx, runID); err != nil {
		return err
	}
	return r.C.CancelWorkflow(ctx, runID, "")
}

// Signal forwards a committed HITL decision to the waiting run (hitl.Store.OnDecision).
func (r Runs) Signal(ctx context.Context, a hitl.Approval) {
	if r.inScope(ctx, a.RunID) != nil {
		return
	}
	_ = r.C.SignalWorkflow(ctx, a.RunID, "", SignalHITL, HITLDecision{ApprovalID: a.ID, Approved: a.Status == "approved"})
}

// Register adds the workflow and activities to a worker.
func Register(w worker.Registry, wf Workflows, a *Activities) {
	w.RegisterWorkflowWithOptions(wf.AgentRun, workflow.RegisterOptions{Name: WorkflowName})
	w.RegisterActivity(a)
}
