package orchestrator

import (
	"context"
	"errors"

	filterpb "go.temporal.io/api/filter/v1"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/converter"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/killswitch"
)

// Memo keys written at start, so a global halt can scope each open run without a database.
const (
	MemoTenant  = "surya_tenant"
	MemoEnv     = "surya_env"
	MemoEnvKind = "surya_env_kind"
)

// Memo returns the scope memo of a run (also used for eval child runs).
func Memo(in *suryav1.AgentRunInput) map[string]any {
	return map[string]any{MemoTenant: in.GetTenantId(), MemoEnv: in.GetEnvironmentId(), MemoEnvKind: in.GetEnvKind()}
}

// OpenLister is the part of client.Client that lists open workflows.
type OpenLister interface {
	ListOpenWorkflow(ctx context.Context, r *workflowservice.ListOpenWorkflowExecutionsRequest) (*workflowservice.ListOpenWorkflowExecutionsResponse, error)
}

// MaxOpenRuns bounds one global-halt sweep (each run is then halted individually).
const MaxOpenRuns = 100000

// ErrNoListing is returned when the client cannot list workflows.
var ErrNoListing = errors.New("orchestrator: temporal client cannot list open workflows")

// Open lists every open AgentRun with its scope (killswitch.Effects.OpenRuns for a global
// halt). A run whose memo is missing is still returned with its id, so it is cancelled even
// though its scope is unknown.
func (r Runs) Open(ctx context.Context) ([]killswitch.RunRef, error) {
	l, ok := r.C.(OpenLister)
	if !ok {
		return nil, ErrNoListing
	}
	dc := converter.GetDefaultDataConverter()
	var out []killswitch.RunRef
	var token []byte
	for {
		resp, err := l.ListOpenWorkflow(ctx, &workflowservice.ListOpenWorkflowExecutionsRequest{
			MaximumPageSize: 1000, NextPageToken: token,
			Filters: &workflowservice.ListOpenWorkflowExecutionsRequest_TypeFilter{
				TypeFilter: &filterpb.WorkflowTypeFilter{Name: WorkflowName},
			},
		})
		if err != nil {
			return out, err
		}
		for _, ex := range resp.GetExecutions() {
			ref := killswitch.RunRef{RunID: ex.GetExecution().GetWorkflowId()}
			fields := ex.GetMemo().GetFields()
			for key, dst := range map[string]*string{MemoTenant: &ref.TenantID, MemoEnv: &ref.EnvironmentID, MemoEnvKind: &ref.EnvKind} {
				if p, ok := fields[key]; ok {
					_ = dc.FromPayload(p, dst)
				}
			}
			out = append(out, ref)
		}
		token = resp.GetNextPageToken()
		if len(token) == 0 || len(out) >= MaxOpenRuns {
			return out, nil
		}
	}
}
