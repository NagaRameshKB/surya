package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"go.temporal.io/sdk/temporal"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Activities hold the side effects of an agent run.
type Activities struct {
	LLM   LLM
	Tools ToolCaller
	Audit Auditor
	DB    tenancy.Beginner // a2a_tasks state; nil disables task updates

	// M4 guard dependencies. Prompts, Risk and Halts are required in production
	// (agentgw wires them); a nil value fails the guard closed.
	Prompts  PromptLoader
	Risk     RiskLookup
	Halts    Suspender
	Sentinel sentinel.Sentinel
	Judge    bool // also ask the model judge (agent "surya-sentinel")
	// Baselines adds per-agent behaviour drift to the sentinel (nil: off). It only adds
	// signal; a missing, cold or failing baseline leaves the fixed detectors in charge.
	Baselines Baselines

	Traces Tracer // M6: decision traces (Rule 17); agentgw wires a telemetry.Recorder
}

// PlanInput is the Plan activity's input.
type PlanInput struct {
	Scope   Scope    `json:"scope"`
	Goal    string   `json:"goal"`
	Allowed []string `json:"allowed"`
}

// PlanOutput is the validated plan, the prompt it was made with (pinned for the run) and
// each step's risk from the signed registry.
type PlanOutput struct {
	Steps     []Step            `json:"steps"`
	PromptSHA string            `json:"prompt_sha256"`
	Risk      map[string]string `json:"risk"`
}

// Plan asks the model for a plan and validates it against the pack bindings. It runs before
// any tool output exists: the privileged planner never reads untrusted tool content.
func (a *Activities) Plan(ctx context.Context, in PlanInput) (PlanOutput, error) {
	sctx := in.Scope.ctx(ctx)
	res, err := a.invoke(sctx, in.Scope, planPrompt(in.Goal, in.Allowed), nil, false)
	if err != nil {
		return PlanOutput{}, err
	}
	steps, why, err := parsePlan(res.Content, in.Allowed)
	if err != nil {
		return PlanOutput{}, temporal.NewNonRetryableApplicationError(err.Error(), "InvalidPlan", err)
	}
	out := PlanOutput{Steps: steps, PromptSHA: res.PromptSHA256, Risk: map[string]string{}}
	for _, st := range steps {
		out.Risk[st.Tool] = a.risk(sctx, st.Tool)
	}
	return out, a.recordPlan(sctx, in.Scope, out, why, in.Allowed)
}

// risk reads a tool's risk from the signed registry; unknown means the worst.
func (a *Activities) risk(ctx context.Context, tool string) string {
	if a.Risk == nil {
		return "destructive"
	}
	t, err := a.Risk.Lookup(ctx, tool)
	switch {
	case err != nil:
		return "destructive"
	case t.Destructive:
		return "destructive"
	}
	return t.AccessMode
}

// CallInput is the CallTool activity's input.
type CallInput struct {
	Scope      Scope  `json:"scope"`
	Step       Step   `json:"step"`
	ApprovalID string `json:"approval_id,omitempty"`
	Risk       string `json:"risk,omitempty"` // from the signed registry, for the trace (M6)
}

// CallTool runs one step through the MCP gateway as the agent, on behalf of the requester.
func (a *Activities) CallTool(ctx context.Context, in CallInput) (ToolOutcome, error) {
	server, tool, _ := strings.Cut(in.Step.Tool, "/")
	meta := map[string]string{"dev.surya/onBehalfOf": in.Scope.RequestedBy, "dev.surya/runId": in.Scope.RunID}
	if in.ApprovalID != "" {
		meta["dev.surya/approvalId"] = in.ApprovalID
	}
	if in.Scope.ForceHITL || slices.Contains(in.Scope.ForceHITLTools, in.Step.Tool) {
		meta["dev.surya/forceHitl"] = "true"
	}
	if len(in.Scope.Chain) > 0 {
		meta["dev.surya/delegation"] = strings.Join(in.Scope.Chain, ",") // outbound A2A (M5)
	}
	sctx := in.Scope.ctx(ctx)
	r, err := a.Tools.CallTool(sctx, server, tool, in.Step.Arguments, meta)
	out := ToolOutcome{Text: r.Text, IsError: r.IsError, ApprovalID: r.ApprovalID}
	if terr := a.recordTool(sctx, in, out, err); terr != nil && err == nil {
		return out, terr
	}
	if err != nil {
		return ToolOutcome{}, temporal.NewNonRetryableApplicationError(err.Error(), "ToolRefused", err)
	}
	return out, nil
}

// DraftInput is the Draft activity's input.
type DraftInput struct {
	Scope        Scope    `json:"scope"`
	Goal         string   `json:"goal"`
	Observations []string `json:"observations"`
}

// Draft answers from tool observations, which enter the model only as tool turns.
func (a *Activities) Draft(ctx context.Context, in DraftInput) (string, error) {
	return a.ask(in.Scope.ctx(ctx), in.Scope, draftPrompt(in.Goal), in.Observations)
}

// QuestionsInput is the Questions activity's input.
type QuestionsInput struct {
	Scope Scope  `json:"scope"`
	Draft string `json:"draft"`
}

// Questions derives verification questions from the draft (CoVe step 2).
func (a *Activities) Questions(ctx context.Context, in QuestionsInput) ([]string, error) {
	s := in.Scope
	s.External = true // the draft derives from tool output
	out, err := a.ask(in.Scope.ctx(ctx), s, questionsPrompt(in.Draft), nil)
	if err != nil {
		return nil, err
	}
	return parseQuestions(out), nil
}

// AnswerInput is the Answer activity's input. It deliberately has no draft field: each
// question is answered independently of the draft (factored CoVe).
type AnswerInput struct {
	Scope        Scope    `json:"scope"`
	Question     string   `json:"question"`
	Observations []string `json:"observations"`
}

// Answer answers one verification question from the observations only (CoVe step 3).
func (a *Activities) Answer(ctx context.Context, in AnswerInput) (string, error) {
	return a.ask(in.Scope.ctx(ctx), in.Scope, in.Question, in.Observations)
}

// ReviseInput is the Revise activity's input.
type ReviseInput struct {
	Scope     Scope    `json:"scope"`
	Goal      string   `json:"goal"`
	Draft     string   `json:"draft"`
	Questions []string `json:"questions"`
	Answers   []string `json:"answers"`
}

// Revise produces the final answer from the draft and its verification (CoVe step 4).
func (a *Activities) Revise(ctx context.Context, in ReviseInput) (string, error) {
	s := in.Scope
	s.External = true
	final, err := a.ask(in.Scope.ctx(ctx), s, revisePrompt(in.Goal, in.Draft, in.Questions, in.Answers), nil)
	if err != nil {
		return "", err
	}
	return final, a.trace(in.Scope.ctx(ctx), s, telemetry.Decision{
		Kind: telemetry.KindAnswer, Summary: fmt.Sprintf("draft revised against %d independent verification question(s)", len(in.Questions)),
		Options: in.Questions, Action: "answer", Confidence: 1,
	})
}

// ask makes one governed model call with the agent's verified, run-pinned system prompt.
// Every call after the plan works on tool-derived data, so it is quarantined: its output is
// returned as data and never parsed for actions (dual-LLM, M4).
func (a *Activities) ask(ctx context.Context, s Scope, prompt string, observations []string) (string, error) {
	res, err := a.invoke(ctx, s, prompt, observations, true)
	return res.Content, err
}

func (a *Activities) invoke(ctx context.Context, s Scope, prompt string, observations []string, quarantined bool) (llmgw.Result, error) {
	msgs := []llmgw.Message{{Role: llmgw.RoleUser, Content: prompt}}
	for _, o := range observations {
		msgs = append(msgs, llmgw.Message{Role: llmgw.RoleTool, Content: o})
	}
	res, err := a.LLM.Invoke(ctx, llmgw.Call{
		Agent: s.Agent, Messages: msgs, Tainted: s.External || len(observations) > 0,
		Quarantined: quarantined, PromptSHA256: s.PromptSHA,
	}, nil)
	if errors.Is(err, llmgw.ErrForbidden) || errors.Is(err, llmgw.ErrBadRequest) ||
		errors.Is(err, llmgw.ErrHalted) || errors.Is(err, llmgw.ErrThrottled) {
		return res, temporal.NewNonRetryableApplicationError(err.Error(), "LLMRefused", err)
	}
	return res, err
}

// TransitionInput is the Transition activity's input.
type TransitionInput struct {
	Scope    Scope    `json:"scope"`
	State    string   `json:"state"`
	Answer   string   `json:"answer,omitempty"`
	Detail   string   `json:"detail,omitempty"`
	Proposed []string `json:"proposed,omitempty"` // dry-run proposals (M5), for the read model
}

// Transition audits a run state change and mirrors it onto the A2A task, if one exists.
func (a *Activities) Transition(ctx context.Context, in TransitionInput) error {
	ctx = in.Scope.ctx(ctx)
	if err := a.Audit.Record(ctx, audit.Event{Type: "run.state", Payload: map[string]any{
		"run_id": in.Scope.RunID, "agent": in.Scope.Agent, "state": in.State, "detail": in.Detail,
		"requested_by": in.Scope.RequestedBy,
	}}); err != nil {
		return err
	}
	final := in.State != StateWorking
	if err := a.updateRun(ctx, in.Scope, runUpdate{State: in.State, Detail: in.Detail, Proposed: in.Proposed, Final: final}); err != nil {
		return err
	}
	if err := a.trace(ctx, in.Scope, telemetry.Decision{
		Kind: telemetry.KindState, Summary: in.Detail, Action: in.State, Confidence: 1,
	}); err != nil {
		return err
	}
	if a.DB == nil {
		return nil
	}
	return tenancy.WithTx(ctx, a.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE surya.a2a_tasks SET state = $2, answer = NULLIF($3, ''), updated_at = now()
			WHERE id::text = $1 AND state NOT IN ('TASK_STATE_COMPLETED', 'TASK_STATE_FAILED',
			'TASK_STATE_CANCELED', 'TASK_STATE_REJECTED')`, in.Scope.RunID, in.State, in.Answer)
		return err
	})
}
