package orchestrator

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

type memTracer struct {
	mu sync.Mutex
	ds []telemetry.Decision
}

func (m *memTracer) Record(_ context.Context, d telemetry.Decision) (*suryav1.TraceEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ds = append(m.ds, d)
	return &suryav1.TraceEvent{}, nil
}

func (m *memTracer) kinds() string {
	var k []string
	for _, d := range m.ds {
		k = append(k, d.Kind)
	}
	return strings.Join(k, ",")
}

func TestRunRecordsEveryDecision(t *testing.T) {
	plan := `{"steps":[{"tool":"demo-ops/read_metrics","arguments":{"service":"checkout"}}],` +
		`"reasoning":{"summary":"metrics answer the question","options":["read_metrics","restart_service"],"confidence":0.8}}`
	h := newHarness(t, plan)
	tr := &memTracer{}
	h.acts.Traces = tr
	if res := h.run(t, input()); res.GetState() != StateCompleted {
		t.Fatalf("state %s", res.GetState())
	}
	if got := tr.kinds(); got != "state,plan,guard,guard,tool,guard,guard,answer,state" {
		t.Fatalf("decisions %s", got)
	}
	p := tr.ds[1]
	if p.Summary != "metrics answer the question" || p.Confidence != 0.8 || p.Action != "demo-ops/read_metrics" ||
		p.RunID != "run-1" || p.Agent != "triage" || p.Trust != suryav1.TrustLevel_TRUST_LEVEL_AUTHENTICATED_USER {
		t.Fatalf("plan decision %+v", p)
	}
	tool := tr.ds[4]
	if tool.Action != "demo-ops/read_metrics" || tool.Checks[0].Detail != "risk=read" || !tool.Checks[2].Passed {
		t.Fatalf("tool decision %+v", tool)
	}
	if last := tr.ds[len(tr.ds)-1]; last.Action != StateCompleted {
		t.Fatalf("final decision %+v", last)
	}
}

func TestRunReadModelIsScopedAndFinal(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	bg := context.Background()
	rec := &telemetry.Recorder{DB: db.App}
	a := &Activities{Audit: audit.Recorder{DB: db.App}, DB: db.App, Traces: rec}
	s := Scope{RunID: "wf-1", Agent: "triage", TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev", RequestedBy: "alice"}
	steps := []TransitionInput{
		{Scope: s, State: StateWorking},
		{Scope: s, State: StateCompleted, Proposed: []string{"demo-ops/restart_service"}},
		{Scope: s, State: StateFailed, Detail: "late"},
	}
	if err := a.Transition(bg, steps[0]); err != nil {
		t.Fatal(err)
	}
	out := PlanOutput{Steps: []Step{{Tool: "demo-ops/read_metrics"}}, PromptSHA: pinned, Risk: map[string]string{"demo-ops/read_metrics": "read"}}
	if err := a.recordPlan(s.ctx(bg), s, out, Reasoning{}, nil); err != nil {
		t.Fatal(err)
	}
	for _, st := range steps[1:] {
		if err := a.Transition(bg, st); err != nil {
			t.Fatal(err)
		}
	}
	var state, plan, proposed string
	var done bool
	if err := db.Admin.QueryRow(bg, `SELECT state, plan, proposed, finished_at IS NOT NULL FROM surya.agent_runs
		WHERE id = 'wf-1'`).Scan(&state, &plan, &proposed, &done); err != nil {
		t.Fatal(err)
	}
	if state != StateCompleted || plan != `["demo-ops/read_metrics"]` || proposed != `["demo-ops/restart_service"]` || !done {
		t.Fatalf("read model %s %s %s %v", state, plan, proposed, done)
	}
	if rec.Stored() != 4 {
		t.Fatalf("traces stored %d", rec.Stored())
	}
	other := s
	other.EnvironmentID, other.EnvKind = envs["prod"], "prod"
	if err := a.Transition(bg, TransitionInput{Scope: other, State: StateWorking}); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.Admin.QueryRow(bg, `SELECT count(*) FROM surya.agent_runs WHERE id = 'wf-1'`).Scan(&n)
	if n != 2 {
		t.Fatalf("same run id in two environments must be two rows, got %d", n)
	}
}

type failingTracer struct{}

func (failingTracer) Record(context.Context, telemetry.Decision) (*suryav1.TraceEvent, error) {
	return nil, errors.New("trace store down")
}

// A decision that cannot be stored stops the run before any tool is called: the trace is part
// of the run's audit trail (design §3), unlike the OTLP export, which may drop.
func TestTraceStorageFailureStopsTheRun(t *testing.T) {
	h := newHarness(t, readPlan)
	h.acts.Traces = failingTracer{}
	h.env.ExecuteWorkflow(Workflows{HITLTimeout: time.Hour}.AgentRun, input())
	if !h.env.IsWorkflowCompleted() {
		t.Fatal("workflow did not finish")
	}
	var res suryav1.AgentRunResult
	if err := h.env.GetWorkflowResult(&res); err == nil && res.GetState() == StateCompleted {
		t.Fatalf("run completed without its traces: %+v", &res)
	}
	if len(h.tools.calls) != 0 {
		t.Fatalf("tool called without a stored trace: %v", h.tools.calls)
	}
}
