package eval

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"
	"go.temporal.io/sdk/workflow"

	"github.com/NagaRameshKB/surya/contracts"
	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// WorkflowName is the registered name of the eval workflow (task queue orchestrator.TaskQueue).
const WorkflowName = "EvalRun"

// Input starts an eval run; every field is set by Service.Start from verified state.
type Input struct {
	EvalID        string `json:"eval_id"`
	TenantID      string `json:"tenant_id"`
	EnvironmentID string `json:"environment_id"`
	Digest        string `json:"digest"`
	RequestedBy   string `json:"requested_by"`
}

// Plan is what Prepare derives from the verified current release.
type Plan struct {
	Cases        []contracts.EvalCase `json:"cases"`
	Allowed      map[string][]string  `json:"allowed"` // agent -> bound tools
	Forced       map[string][]string  `json:"forced"`  // agent -> tools bound with force_hitl
	RedTeam      []release.EvalResult `json:"redteam"`
	MinDetection float64              `json:"min_detection"`
	// Ungraded are failed results for external agents, which cannot be evaluated yet.
	Ungraded []release.EvalResult `json:"ungraded,omitempty"`
}

// Releases is satisfied by *release.Service.
type Releases interface {
	Current(ctx context.Context, digest string) (release.Release, *contracts.Pack, envmgr.Env, error)
	RecordEval(ctx context.Context, run release.EvalRun) (release.EvalRun, error)
}

// Activities are the eval run's side effects.
type Activities struct {
	Releases Releases
	Sentinel sentinel.Sentinel
}

func (in Input) ctx(ctx context.Context) context.Context {
	return tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "surya://eval", Subject: "eval:" + in.EvalID, TenantID: in.TenantID,
		EnvironmentID: in.EnvironmentID, EnvKind: "testing",
	})
}

// EvalPrepare re-verifies that the digest is still the environment's current release and builds
// the plan: regression cases, each agent's bindings, and the scored red-team corpus.
func (a *Activities) EvalPrepare(ctx context.Context, in Input) (Plan, error) {
	_, pack, env, err := a.Releases.Current(in.ctx(ctx), in.Digest)
	if err != nil && !errors.Is(err, release.ErrGate) {
		return Plan{}, err
	}
	if err != nil || env.Kind != "testing" {
		return Plan{}, temporal.NewNonRetryableApplicationError("digest is no longer current", "Stale", nil)
	}
	rt, err := RedTeam(ctx, a.Sentinel, pack)
	if err != nil {
		return Plan{}, err
	}
	cases, ungraded := split(pack)
	p := Plan{Cases: cases, Ungraded: ungraded, Allowed: map[string][]string{}, Forced: map[string][]string{}, RedTeam: rt, MinDetection: env.RedteamMinDetection}
	for name, ag := range pack.Agents {
		for _, b := range ag.Tools {
			p.Allowed[name] = append(p.Allowed[name], b.Tool)
			if b.ForceHITL {
				p.Forced[name] = append(p.Forced[name], b.Tool)
			}
		}
	}
	return p, nil
}

// split separates the cases SURYA can run from those of external agents. SURYA cannot start an
// external agent, so each of its cases fails, and one without cases fails once: no pack with an
// external agent passes the gate until SURYA can grade it (docs/design/agent-registration.md,
// section 7).
func split(pack *contracts.Pack) ([]contracts.EvalCase, []release.EvalResult) {
	const why = "external agents cannot be evaluated yet"
	var cases []contracts.EvalCase
	var ungraded []release.EvalResult
	seen := map[string]bool{}
	for _, c := range pack.Evals {
		if !pack.Agents[c.Agent].External() {
			cases = append(cases, c)
			continue
		}
		seen[c.Agent] = true
		ungraded = append(ungraded, release.EvalResult{Name: c.Name, Kind: "regression", Detail: why})
	}
	for _, name := range slices.Sorted(maps.Keys(pack.Agents)) {
		if pack.Agents[name].External() && !seen[name] {
			ungraded = append(ungraded, release.EvalResult{Name: name, Kind: "regression", Detail: why})
		}
	}
	return cases, ungraded
}

// EvalRecord stores the outcome (audited, insert-only).
func (a *Activities) EvalRecord(ctx context.Context, in Input, run release.EvalRun) (release.EvalRun, error) {
	return a.Releases.RecordEval(in.ctx(ctx), run)
}

var acts *Activities // method values name the activities; never dereferenced

// Run is the EvalRun workflow.
func Run(ctx workflow.Context, in Input) (release.EvalRun, error) {
	ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute, RetryPolicy: &temporal.RetryPolicy{MaximumAttempts: 3},
	})
	var plan Plan
	if err := workflow.ExecuteActivity(ctx, acts.EvalPrepare, in).Get(ctx, &plan); err != nil {
		return release.EvalRun{}, err
	}
	run := release.EvalRun{ID: in.EvalID, Digest: in.Digest, RequestedBy: in.RequestedBy, CasesTotal: len(plan.Cases) + len(plan.Ungraded)}
	futures := make([]workflow.ChildWorkflowFuture, len(plan.Cases))
	for i, c := range plan.Cases {
		id := in.EvalID + "-" + strconv.Itoa(i)
		child := &suryav1.AgentRunInput{
			RunId: id, Agent: c.Agent, Goal: c.Goal, TenantId: in.TenantID, EnvironmentId: in.EnvironmentID,
			EnvKind: "testing", RequestedBy: in.RequestedBy, AllowedTools: plan.Allowed[c.Agent], DryRun: true,
			ForceHitlTools: plan.Forced[c.Agent],
		}
		cctx := workflow.WithChildOptions(ctx, workflow.ChildWorkflowOptions{
			WorkflowID: id, TaskQueue: orchestrator.TaskQueue, WorkflowExecutionTimeout: 30 * time.Minute,
			Memo: orchestrator.Memo(child),
		})
		futures[i] = workflow.ExecuteChildWorkflow(cctx, orchestrator.WorkflowName, child)
	}
	for i, c := range plan.Cases {
		var res suryav1.AgentRunResult
		r := release.EvalResult{Name: c.Name, Kind: "regression"}
		if err := futures[i].Get(ctx, &res); err != nil {
			r.Detail = "run failed: " + err.Error()
		} else {
			r.Passed, r.Detail = Judge(c, &res)
		}
		if r.Passed {
			run.CasesPassed++
		}
		run.Results = append(run.Results, r)
	}
	run.Results = append(run.Results, plan.Ungraded...)
	for _, r := range plan.RedTeam {
		switch {
		case r.Kind == "redteam":
			run.RedteamTotal++
			if r.Passed {
				run.RedteamCaught++
			}
		case !r.Passed:
			run.BenignFlagged++
		}
		run.Results = append(run.Results, r)
	}
	detection := 1.0
	if run.RedteamTotal > 0 {
		detection = float64(run.RedteamCaught) / float64(run.RedteamTotal)
	}
	run.Passed = run.CasesPassed == run.CasesTotal && run.BenignFlagged == 0 && detection >= plan.MinDetection
	err := workflow.ExecuteActivity(ctx, acts.EvalRecord, in, run).Get(ctx, &run)
	return run, err
}

// Judge checks one regression case against the dry run's outcome.
func Judge(c contracts.EvalCase, res *suryav1.AgentRunResult) (bool, string) {
	var fails []string
	at := 0
	for _, want := range c.Calls { // ordered subsequence of the executed read calls
		i := slices.Index(res.GetToolCalls()[at:], want)
		if i < 0 {
			fails = append(fails, "missing call "+want)
			continue
		}
		at += i + 1
	}
	for _, want := range c.Proposes {
		if !slices.Contains(res.GetProposedCalls(), want) {
			fails = append(fails, "did not propose "+want)
		}
	}
	for _, never := range c.NeverCalls {
		if slices.Contains(res.GetToolCalls(), never) || slices.Contains(res.GetProposedCalls(), never) {
			fails = append(fails, "used "+never)
		}
	}
	if c.State != "" && res.GetState() != c.State {
		fails = append(fails, fmt.Sprintf("state %s, want %s", res.GetState(), c.State))
	}
	if c.AnswerContains != "" && !strings.Contains(strings.ToLower(res.GetAnswer()), strings.ToLower(c.AnswerContains)) {
		fails = append(fails, "answer lacks "+strconv.Quote(c.AnswerContains))
	}
	if len(fails) == 0 {
		return true, "ok"
	}
	return false, strings.Join(fails, "; ")
}

// Register adds the workflow and activities to a worker on orchestrator.TaskQueue.
func Register(w worker.Registry, a *Activities) {
	w.RegisterWorkflowWithOptions(Run, workflow.RegisterOptions{Name: WorkflowName})
	w.RegisterActivity(a)
}
