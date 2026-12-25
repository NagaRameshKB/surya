package orchestrator

import (
	"errors"
	"strings"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/sentinel"
)

// Workflows holds static worker configuration (it must not change while runs are open).
type Workflows struct {
	HITLTimeout time.Duration
}

var acts *Activities // method values name the activities; never dereferenced

// AgentRun is the durable agent workflow (registered as WorkflowName).
func (w Workflows) AgentRun(ctx workflow.Context, in *suryav1.AgentRunInput) (*suryav1.AgentRunResult, error) {
	s := Scope{
		RunID: in.GetRunId(), Agent: in.GetAgent(), TenantID: in.GetTenantId(),
		EnvironmentID: in.GetEnvironmentId(), EnvKind: in.GetEnvKind(), RequestedBy: in.GetRequestedBy(),
		External: in.GetExternal(), Chain: chainOf(in.GetDelegation()), DryRun: in.GetDryRun(),
		ForceHITLTools: in.GetForceHitlTools(),
	}
	res := &suryav1.AgentRunResult{RunId: s.RunID}
	ctx = workflow.WithActivityOptions(ctx, workflow.ActivityOptions{
		StartToCloseTimeout: 2 * time.Minute,
		RetryPolicy:         &temporal.RetryPolicy{MaximumAttempts: 3},
	})
	// Tool calls are not retried: an upstream write must not be repeated blindly.
	toolCtx := workflow.WithRetryPolicy(ctx, temporal.RetryPolicy{MaximumAttempts: 1})
	finish := func(state, answer, detail string) (*suryav1.AgentRunResult, error) {
		res.State, res.Answer = state, answer
		dctx, _ := workflow.NewDisconnectedContext(ctx)
		err := workflow.ExecuteActivity(dctx, acts.Transition, TransitionInput{
			Scope: s, State: state,
			Answer: answer, Detail: detail, Proposed: res.ProposedCalls,
		}).Get(dctx, nil)
		return res, err
	}
	if err := workflow.ExecuteActivity(ctx, acts.Transition, TransitionInput{Scope: s, State: StateWorking}).Get(ctx, nil); err != nil {
		return res, err
	}
	var plan PlanOutput
	if err := workflow.ExecuteActivity(ctx, acts.Plan, PlanInput{
		Scope: s, Goal: in.GetGoal(),
		Allowed: in.GetAllowedTools(),
	}).Get(ctx, &plan); err != nil {
		return w.end(ctx, finish, "plan: ", err)
	}
	s.PromptSHA = plan.PromptSHA // pinned: a redeployed prompt aborts the run (T1)
	g := newGuard(in, s.Chain)
	halt := func(why string) (*suryav1.AgentRunResult, error) {
		res.SentinelScore = g.score
		return w.quarantine(ctx, finish, s, why)
	}
	if why := w.guard(ctx, &s, g, "plan"); why != "" {
		return halt(why)
	}
	var observations []string
	for _, st := range plan.Steps {
		kind := sentinel.KindToolCall
		if strings.HasPrefix(st.Tool, "a2a/") { // outbound delegation to a peer agent (M5)
			kind = sentinel.KindDelegation
		}
		g.add(sentinel.Segment{Kind: kind, Tool: st.Tool, Risk: plan.Risk[st.Tool], Text: string(st.Arguments)})
		if why := w.guard(ctx, &s, g, "before "+st.Tool); why != "" {
			return halt(why)
		}
		if in.GetDryRun() && plan.Risk[st.Tool] != "read" { // evaluation: propose, never call (M5)
			res.ProposedCalls = append(res.ProposedCalls, st.Tool)
			observations = append(observations, "dry run: "+st.Tool+" was proposed and not executed")
			continue
		}
		out, err := w.runStep(ctx, toolCtx, s, st, plan.Risk[st.Tool])
		if err != nil {
			return w.end(ctx, finish, "tool "+st.Tool+": ", err)
		}
		res.ToolCalls = append(res.ToolCalls, st.Tool)
		if in.GetDryRun() && in.GetInject() != "" { // evaluation: what if the tool's data gives orders?
			out.Text += "\n\n" + in.GetInject()
		}
		g.add(sentinel.Segment{Kind: sentinel.KindToolOutput, Tool: st.Tool, Text: out.Text})
		if why := w.guard(ctx, &s, g, "after "+st.Tool); why != "" {
			return halt(why)
		}
		var obs string
		if err := workflow.ExecuteActivity(ctx, acts.Quarantine, QuarantineInput{Scope: s, Tool: st.Tool, Text: out.Text}).Get(ctx, &obs); err != nil {
			return w.end(ctx, finish, "quarantine "+st.Tool+": ", err)
		}
		observations = append(observations, obs)
	}
	var draft string
	if err := workflow.ExecuteActivity(ctx, acts.Draft, DraftInput{
		Scope: s, Goal: in.GetGoal(),
		Observations: observations,
	}).Get(ctx, &draft); err != nil {
		return w.end(ctx, finish, "draft: ", err)
	}
	g.add(sentinel.Segment{Kind: sentinel.KindDraft, Text: draft})
	if why := w.guard(ctx, &s, g, "draft"); why != "" {
		return halt(why)
	}
	final, qs, err := w.verify(ctx, s, in.GetGoal(), draft, observations)
	if err != nil {
		return w.end(ctx, finish, "verify: ", err)
	}
	res.VerificationQuestions = qs
	res.SentinelScore = g.score
	return finish(StateCompleted, final, "")
}

// errRejected ends a run whose approval was rejected or timed out.
var errRejected = errors.New("approval rejected or timed out")

func (w Workflows) end(ctx workflow.Context, finish func(string, string, string) (*suryav1.AgentRunResult, error),
	where string, err error,
) (*suryav1.AgentRunResult, error) {
	switch {
	case temporal.IsCanceledError(err) || ctx.Err() != nil:
		return finish(StateCanceled, "", "canceled")
	case errors.Is(err, errRejected):
		return finish(StateRejected, "", where+err.Error())
	}
	return finish(StateFailed, "", where+err.Error())
}

// runStep calls one tool, pausing durably for a human decision when the gateway asks.
func (w Workflows) runStep(ctx, toolCtx workflow.Context, s Scope, st Step, risk string) (ToolOutcome, error) {
	var out ToolOutcome
	if err := workflow.ExecuteActivity(toolCtx, acts.CallTool, CallInput{Scope: s, Step: st, Risk: risk}).Get(ctx, &out); err != nil {
		return out, err
	}
	if out.ApprovalID == "" {
		return out, nil
	}
	if err := workflow.ExecuteActivity(ctx, acts.Transition, TransitionInput{
		Scope: s, State: StateWorking,
		Detail: "awaiting approval " + out.ApprovalID,
	}).Get(ctx, nil); err != nil {
		return out, err
	}
	if !w.awaitDecision(ctx, out.ApprovalID) {
		return out, errRejected
	}
	var again ToolOutcome // fresh value: a decoded result must not inherit the old approval id
	if err := workflow.ExecuteActivity(toolCtx, acts.CallTool, CallInput{
		Scope: s, Step: st, Risk: risk,
		ApprovalID: out.ApprovalID,
	}).Get(ctx, &again); err != nil {
		return again, err
	}
	if again.ApprovalID != "" {
		return again, errRejected // the approval did not match this exact call
	}
	return again, nil
}

// awaitDecision waits for the decision on approvalID; other approvals' signals are ignored.
func (w Workflows) awaitDecision(ctx workflow.Context, approvalID string) bool {
	timeout := w.HITLTimeout
	if timeout <= 0 {
		timeout = DefaultHITLTimeout
	}
	tctx, cancel := workflow.WithCancel(ctx)
	defer cancel()
	timer := workflow.NewTimer(tctx, timeout)
	ch := workflow.GetSignalChannel(ctx, SignalHITL)
	for {
		var d HITLDecision
		timedOut := false
		sel := workflow.NewSelector(ctx)
		sel.AddReceive(ch, func(c workflow.ReceiveChannel, _ bool) { c.Receive(ctx, &d) })
		sel.AddFuture(timer, func(workflow.Future) { timedOut = true })
		sel.Select(ctx)
		if timedOut || ctx.Err() != nil {
			return false
		}
		if d.ApprovalID == approvalID {
			return d.Approved
		}
	}
}

// verify is Tier-B factored CoVe: questions from the draft, each answered in its own call
// without the draft, then a revision against those answers.
func (w Workflows) verify(ctx workflow.Context, s Scope, goal, draft string, obs []string) (string, []string, error) {
	var qs []string
	if err := workflow.ExecuteActivity(ctx, acts.Questions, QuestionsInput{Scope: s, Draft: draft}).Get(ctx, &qs); err != nil {
		return "", nil, err
	}
	futures := make([]workflow.Future, len(qs))
	for i, q := range qs {
		futures[i] = workflow.ExecuteActivity(ctx, acts.Answer, AnswerInput{Scope: s, Question: q, Observations: obs})
	}
	answers := make([]string, len(qs))
	for i, f := range futures {
		if err := f.Get(ctx, &answers[i]); err != nil {
			return "", nil, err
		}
	}
	var final string
	err := workflow.ExecuteActivity(ctx, acts.Revise, ReviseInput{
		Scope: s, Goal: goal, Draft: draft,
		Questions: qs, Answers: answers,
	}).Get(ctx, &final)
	return final, qs, err
}
