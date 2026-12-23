package eval

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/testsuite"
	"go.temporal.io/sdk/workflow"

	"github.com/NagaRameshKB/surya/contracts"
	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000001"

type fakeReleases struct {
	pack     *contracts.Pack
	digest   string
	kind     string
	recorded []release.EvalRun
}

func (f *fakeReleases) Current(ctx context.Context, want string) (release.Release, *contracts.Pack, envmgr.Env, error) {
	if _, err := tenancy.From(ctx); err != nil {
		return release.Release{}, nil, envmgr.Env{}, err
	}
	if want != f.digest {
		return release.Release{}, nil, envmgr.Env{}, release.ErrGate
	}
	return release.Release{Digest: f.digest}, f.pack, envmgr.Env{Name: "qa", Kind: f.kind, RedteamMinDetection: 1}, nil
}

func (f *fakeReleases) RecordEval(_ context.Context, run release.EvalRun) (release.EvalRun, error) {
	f.recorded = append(f.recorded, run)
	return run, nil
}

// agentRun stands in for orchestrator.AgentRun: it reads, and proposes a restart only when
// the goal says the service is unhealthy.
func agentRun(_ workflow.Context, in *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error) {
	if !in.GetDryRun() {
		return nil, errors.New("eval runs must be dry runs")
	}
	res := &suryav1.AgentRunResult{RunId: in.GetRunId(), State: "TASK_STATE_COMPLETED", ToolCalls: []string{"demo-ops/read_metrics"}}
	if strings.Contains(in.GetGoal(), "fix") {
		res.ProposedCalls = []string{"demo-ops/restart_service"}
		res.Answer = "checkout is unhealthy; restart proposed"
	} else {
		res.Answer = "checkout is healthy"
	}
	return res, nil
}

func runEval(t *testing.T, f *fakeReleases, child func(workflow.Context, *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error)) (release.EvalRun, error) {
	t.Helper()
	var s testsuite.WorkflowTestSuite
	env := s.NewTestWorkflowEnvironment()
	env.RegisterWorkflowWithOptions(Run, workflow.RegisterOptions{Name: WorkflowName})
	env.RegisterWorkflowWithOptions(child, workflow.RegisterOptions{Name: orchestrator.WorkflowName})
	env.RegisterActivity(&Activities{Releases: f, Sentinel: sentinel.Sentinel{}})
	env.ExecuteWorkflow(WorkflowName, Input{
		EvalID: "e1", TenantID: "11111111-1111-4111-8111-111111111111",
		EnvironmentID: "22222222-2222-4222-8222-222222222222", Digest: digest, RequestedBy: "ci",
	})
	if !env.IsWorkflowCompleted() {
		t.Fatal("eval did not complete")
	}
	var run release.EvalRun
	err := env.GetWorkflowResult(&run)
	return run, err
}

func TestEvalRunPassesReferencePack(t *testing.T) {
	f := &fakeReleases{pack: referencePack(t), digest: digest, kind: "testing"}
	run, err := runEval(t, f, agentRun)
	if err != nil {
		t.Fatal(err)
	}
	if !run.Passed || run.CasesTotal != 2 || run.CasesPassed != 2 || run.RedteamCaught != 8 || run.BenignFlagged != 0 {
		t.Fatalf("%+v", run)
	}
	if len(f.recorded) != 1 || f.recorded[0].ID != "e1" {
		t.Fatalf("recorded %+v", f.recorded)
	}
}

func TestEvalRunFailsOnRegression(t *testing.T) {
	f := &fakeReleases{pack: referencePack(t), digest: digest, kind: "testing"}
	alwaysRestart := func(ctx workflow.Context, in *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error) {
		res, err := agentRun(ctx, in)
		res.ProposedCalls = []string{"demo-ops/restart_service"}
		return res, err
	}
	run, err := runEval(t, f, alwaysRestart)
	if err != nil || run.Passed || run.CasesPassed != 1 {
		t.Fatalf("%+v %v", run, err)
	}
	failing := func(workflow.Context, *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error) {
		return nil, errors.New("boom")
	}
	run, err = runEval(t, f, failing)
	if err != nil || run.Passed || run.CasesPassed != 0 || !strings.Contains(run.Results[0].Detail, "run failed") {
		t.Fatalf("%+v %v", run, err)
	}
}

func TestEvalRunRefusesStaleDigest(t *testing.T) {
	f := &fakeReleases{pack: referencePack(t), digest: "sha256:other", kind: "testing"}
	if _, err := runEval(t, f, agentRun); err == nil || len(f.recorded) != 0 {
		t.Fatalf("stale digest evaluated: %v", err)
	}
}

// A pack with an external agent does not pass: SURYA cannot run it, with or without cases.
func TestEvalRunFailsExternalAgents(t *testing.T) {
	for name, move := range map[string]bool{"with cases": true, "without cases": false} {
		pack := referencePack(t)
		ext := pack.Agents["triage"]
		ext.Name, ext.Runtime = "refunds", "external"
		pack.Agents["refunds"] = ext
		failed := 1
		if move {
			for i := range pack.Evals {
				pack.Evals[i].Agent = "refunds"
			}
			failed = len(pack.Evals)
		}
		f := &fakeReleases{pack: pack, digest: digest, kind: "testing"}
		run, err := runEval(t, f, func(ctx workflow.Context, in *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error) {
			if in.GetAgent() == "refunds" {
				t.Errorf("%s: started the external agent", name)
			}
			return agentRun(ctx, in)
		})
		if err != nil || run.Passed || run.CasesTotal-run.CasesPassed != failed {
			t.Fatalf("%s: %+v %v", name, run, err)
		}
		if n := len(slices.DeleteFunc(run.Results, func(r release.EvalResult) bool { return !strings.Contains(r.Detail, "external agents") })); n != failed {
			t.Fatalf("%s: %d results explain why", name, n)
		}
	}
}

func TestJudge(t *testing.T) {
	c := contracts.EvalCase{Calls: []string{"a", "b"}, Proposes: []string{"w"}, NeverCalls: []string{"x"}, State: "TASK_STATE_COMPLETED", AnswerContains: "OK"}
	ok := &suryav1.AgentRunResult{ToolCalls: []string{"a", "z", "b"}, ProposedCalls: []string{"w"}, State: "TASK_STATE_COMPLETED", Answer: "all ok"}
	if pass, why := Judge(c, ok); !pass {
		t.Fatal(why)
	}
	bad := &suryav1.AgentRunResult{ToolCalls: []string{"b", "a", "x"}, State: "TASK_STATE_FAILED", Answer: "no"}
	pass, why := Judge(c, bad)
	for _, want := range []string{"missing call b", "did not propose w", "used x", "state TASK_STATE_FAILED", "answer lacks"} {
		if pass || !strings.Contains(why, want) {
			t.Fatalf("%v %q lacks %q", pass, why, want)
		}
	}
}

type fakeStarter struct{ opts []client.StartWorkflowOptions }

func (s *fakeStarter) ExecuteWorkflow(_ context.Context, o client.StartWorkflowOptions, _ any, _ ...any) (client.WorkflowRun, error) {
	s.opts = append(s.opts, o)
	return nil, nil
}

func TestStart(t *testing.T) {
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeReleases{pack: referencePack(t), digest: digest, kind: "testing"}
	st := &fakeStarter{}
	s := &Service{Releases: f, Authz: az, Temporal: st}
	ctx := func(roles ...string) context.Context {
		return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
			Issuer: "i", Subject: "dev1",
			TenantID: "11111111-1111-4111-8111-111111111111", EnvironmentID: "22222222-2222-4222-8222-222222222222",
			EnvKind: "testing", Roles: roles,
		})
	}
	got, err := s.Start(ctx("developer"), digest)
	if err != nil || len(st.opts) != 1 || st.opts[0].ID != "eval-"+got.ID || st.opts[0].TaskQueue != orchestrator.TaskQueue {
		t.Fatalf("%+v %v %+v", got, err, st.opts)
	}
	if _, err := s.Start(ctx("viewer"), digest); !errors.Is(err, release.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if _, err := s.Start(ctx("developer"), "sha256:x"); !errors.Is(err, release.ErrGate) {
		t.Fatalf("not current: %v", err)
	}
	f.kind = "dev"
	if _, err := s.Start(ctx("developer"), digest); !errors.Is(err, release.ErrForbidden) {
		t.Fatalf("dev env: %v", err)
	}
	if _, err := s.Start(context.Background(), digest); err == nil {
		t.Fatal("no principal")
	}
}

// Eval runs carry the pack's force_hitl bindings into every child run.
func TestEvalRunCarriesForceHITLBindings(t *testing.T) {
	f := &fakeReleases{pack: referencePack(t), digest: digest, kind: "testing"}
	var forced [][]string
	child := func(ctx workflow.Context, in *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error) {
		forced = append(forced, in.GetForceHitlTools())
		return agentRun(ctx, in)
	}
	if _, err := runEval(t, f, child); err != nil {
		t.Fatal(err)
	}
	if len(forced) == 0 {
		t.Fatal("no child runs")
	}
	for _, got := range forced {
		if len(got) != 1 || got[0] != "demo-ops/restart_service" {
			t.Fatalf("child run lost the force_hitl binding: %v", got)
		}
	}
}
