package orchestrator

import (
	"context"
	"errors"
	"fmt"

	commonpb "go.temporal.io/api/common/v1"
	workflowpb "go.temporal.io/api/workflow/v1"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/converter"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ErrOutOfScope is returned when a run id names a workflow of another tenant or environment.
var ErrOutOfScope = errors.New("orchestrator: run is not in the caller's tenant and environment")

// inScope checks that the workflow id names a run of ctx's tenant and environment, from the
// scope memo written at start. Workflow ids are only run ids, so without this a halt or a
// decision in one tenant could cancel or signal a run of another. A
// global halt sweeps every listed run, whatever its scope (killswitch.GlobalHalt).
func (r Runs) inScope(ctx context.Context, runID string) error {
	if killswitch.GlobalHalt(ctx) {
		return nil
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	d, err := r.C.DescribeWorkflowExecution(ctx, runID, "")
	if err != nil {
		return fmt.Errorf("orchestrator: describe run: %w", err)
	}
	var tenant, env string
	fields := d.GetWorkflowExecutionInfo().GetMemo().GetFields()
	dc := converter.GetDefaultDataConverter()
	for key, dst := range map[string]*string{MemoTenant: &tenant, MemoEnv: &env} {
		if pl, ok := fields[key]; ok {
			_ = dc.FromPayload(pl, dst)
		}
	}
	if tenant != p.TenantID || env != p.EnvironmentID {
		return ErrOutOfScope
	}
	return nil
}

// Described is what Temporal's DescribeWorkflowExecution returns for a run started with in:
// its scope memo. For workflow clients that stand in for Temporal (tests, local tools).
func Described(in *suryav1.AgentRunInput) *workflowservice.DescribeWorkflowExecutionResponse {
	fields := map[string]*commonpb.Payload{}
	dc := converter.GetDefaultDataConverter()
	for k, v := range Memo(in) {
		if pl, err := dc.ToPayload(v); err == nil {
			fields[k] = pl
		}
	}
	return &workflowservice.DescribeWorkflowExecutionResponse{
		WorkflowExecutionInfo: &workflowpb.WorkflowExecutionInfo{Memo: &commonpb.Memo{Fields: fields}},
	}
}
