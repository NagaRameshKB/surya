package orchestrator

import (
	"context"
	"errors"
	"testing"

	commonpb "go.temporal.io/api/common/v1"
	workflowpb "go.temporal.io/api/workflow/v1"
	"go.temporal.io/api/workflowservice/v1"
	"go.temporal.io/sdk/converter"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

type listingWF struct {
	fakeWF
	pages [][]*workflowpb.WorkflowExecutionInfo
	reqs  []*workflowservice.ListOpenWorkflowExecutionsRequest
	err   error
}

func (l *listingWF) ListOpenWorkflow(_ context.Context, r *workflowservice.ListOpenWorkflowExecutionsRequest) (*workflowservice.ListOpenWorkflowExecutionsResponse, error) {
	l.reqs = append(l.reqs, r)
	if l.err != nil {
		return nil, l.err
	}
	i := len(l.reqs) - 1
	resp := &workflowservice.ListOpenWorkflowExecutionsResponse{Executions: l.pages[i]}
	if i+1 < len(l.pages) {
		resp.NextPageToken = []byte{byte(i + 1)}
	}
	return resp, nil
}

func info(t *testing.T, id string, memo map[string]any) *workflowpb.WorkflowExecutionInfo {
	t.Helper()
	m := &commonpb.Memo{Fields: map[string]*commonpb.Payload{}}
	for k, v := range memo {
		p, err := converter.GetDefaultDataConverter().ToPayload(v)
		if err != nil {
			t.Fatal(err)
		}
		m.Fields[k] = p
	}
	return &workflowpb.WorkflowExecutionInfo{Execution: &commonpb.WorkflowExecution{WorkflowId: id}, Memo: m}
}

func TestOpenRunsCarryScope(t *testing.T) {
	in := &suryav1.AgentRunInput{RunId: "r1", TenantId: "t", EnvironmentId: "e", EnvKind: "prod"}
	l := &listingWF{pages: [][]*workflowpb.WorkflowExecutionInfo{
		{info(t, "r1", Memo(in))},
		{info(t, "legacy", nil)},
	}}
	runs, err := Runs{C: l}.Open(context.Background())
	if err != nil || len(runs) != 2 || len(l.reqs) != 2 {
		t.Fatalf("%+v %v", runs, err)
	}
	if r := runs[0]; r.RunID != "r1" || r.TenantID != "t" || r.EnvironmentID != "e" || r.EnvKind != "prod" {
		t.Fatalf("scope %+v", r)
	}
	if runs[1].RunID != "legacy" || l.reqs[1].GetNextPageToken()[0] != 1 || l.reqs[0].GetTypeFilter().GetName() != WorkflowName {
		t.Fatalf("paging %+v", l.reqs)
	}
	l.err = errors.New("unavailable")
	if _, err := (Runs{C: l}).Open(context.Background()); err == nil {
		t.Fatal("list error swallowed")
	}
	if _, err := (Runs{C: &fakeWF{}}).Open(context.Background()); !errors.Is(err, ErrNoListing) {
		t.Fatalf("no lister: %v", err)
	}
}
