package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Tracer is satisfied by *telemetry.Recorder (Rule 17 decision traces).
type Tracer interface {
	Record(ctx context.Context, d telemetry.Decision) (*suryav1.TraceEvent, error)
}

// trace records one decision of run s. Without a tracer (unit tests) nothing is recorded;
// agentgw always wires one, and a storage failure fails the activity.
func (a *Activities) trace(ctx context.Context, s Scope, d telemetry.Decision) error {
	if a.Traces == nil {
		return nil
	}
	d.RunID, d.Agent = s.RunID, s.Agent
	if d.Trust == suryav1.TrustLevel_TRUST_LEVEL_UNSPECIFIED {
		d.Trust = trustOf(s)
	}
	_, err := a.Traces.Record(ctx, d)
	return err
}

func trustOf(s Scope) suryav1.TrustLevel {
	if s.External {
		return suryav1.TrustLevel_TRUST_LEVEL_EXTERNAL
	}
	return suryav1.TrustLevel_TRUST_LEVEL_AUTHENTICATED_USER
}

// runUpdate changes the console's read model of a run; zero fields keep their value.
type runUpdate struct {
	State, Step, Detail string
	Plan, Proposed      []string
	Score               *float64
	Final               bool
}

// updateRun upserts surya.agent_runs in the run's scope; a finished run is never changed
// again (like the A2A task). Without a database it is a no-op.
func (a *Activities) updateRun(ctx context.Context, s Scope, u runUpdate) error {
	if a.DB == nil {
		return nil
	}
	list := func(v []string) string {
		if v == nil {
			return ""
		}
		b, _ := json.Marshal(v)
		return string(b)
	}
	return tenancy.WithTx(ctx, a.DB, func(tx pgx.Tx) error {
		p, err := tenancy.From(ctx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO surya.agent_runs AS r (tenant_id, environment_id, id, agent,
			requested_by, state, step, plan, proposed, sentinel_score, detail, finished_at)
			VALUES ($1, $2, $3, $4, $5, COALESCE(NULLIF($6, ''), 'TASK_STATE_WORKING'), $7,
				COALESCE(NULLIF($8, ''), '[]'), COALESCE(NULLIF($9, ''), '[]'), COALESCE($10, 0), $11,
				CASE WHEN $12 THEN clock_timestamp() END)
			ON CONFLICT (tenant_id, environment_id, id) DO UPDATE SET
				state = COALESCE(NULLIF($6, ''), r.state), step = COALESCE(NULLIF($7, ''), r.step),
				plan = COALESCE(NULLIF($8, ''), r.plan), proposed = COALESCE(NULLIF($9, ''), r.proposed),
				sentinel_score = COALESCE($10, r.sentinel_score), detail = COALESCE(NULLIF($11, ''), r.detail),
				updated_at = clock_timestamp(),
				finished_at = CASE WHEN $12 THEN clock_timestamp() ELSE r.finished_at END
			WHERE r.finished_at IS NULL`,
			p.TenantID, p.EnvironmentID, s.RunID, s.Agent, s.RequestedBy, u.State, clip(u.Step, 200),
			list(u.Plan), list(u.Proposed), u.Score, clip(telemetry.Redact(u.Detail), 1000), u.Final)
		return err
	})
}

// recordPlan traces the plan with the planner's own (untrusted, redacted) reasoning.
func (a *Activities) recordPlan(ctx context.Context, s Scope, out PlanOutput, why Reasoning, allowed []string) error {
	tools := make([]string, 0, len(out.Steps))
	checks := []telemetry.Check{
		{Name: "prompt_signature", Passed: out.PromptSHA != "", Detail: "sha256 " + clip(out.PromptSHA, 16)},
		{Name: "plan_validation", Passed: true, Detail: fmt.Sprintf("%d steps, all bound to the agent", len(out.Steps))},
	}
	for _, st := range out.Steps {
		tools = append(tools, st.Tool)
		checks = append(checks, telemetry.Check{Name: "tool_registry", Passed: true, Detail: st.Tool + " risk=" + out.Risk[st.Tool]})
	}
	options := why.Options
	if len(options) == 0 {
		options = allowed
	}
	summary := why.Summary
	if summary == "" {
		summary = fmt.Sprintf("planned %d step(s)", len(tools))
	}
	if err := a.updateRun(ctx, s, runUpdate{Step: "plan", Plan: tools}); err != nil {
		return err
	}
	return a.trace(ctx, s, telemetry.Decision{
		Kind: telemetry.KindPlan, Summary: summary, Options: options, Action: strings.Join(tools, " -> "),
		Confidence: why.Confidence, Checks: checks,
	})
}

// recordGuard traces a Tier-B guard verdict and moves the run's current step.
func (a *Activities) recordGuard(ctx context.Context, in GuardInput, out GuardOutcome, pinOK bool, extra ...telemetry.Check) error {
	score := out.Score
	if err := a.updateRun(ctx, in.Scope, runUpdate{Step: in.Stage, Score: &score}); err != nil {
		return err
	}
	return a.trace(ctx, in.Scope, telemetry.Decision{
		Kind: telemetry.KindGuard, Summary: "Tier-B guard at " + in.Stage, Options: []string{ActAllow, ActFlag, ActQuarantine},
		Action: out.Action, Confidence: 1 - out.Score, Checks: append([]telemetry.Check{
			{Name: "prompt_signature", Passed: pinOK, Detail: "run-pinned system prompt"},
			{Name: "intent_sentinel", Passed: out.Action == ActAllow, Detail: fmt.Sprintf("score %.2f %s", out.Score, strings.Join(out.Signals, " "))},
		}, extra...),
	})
}

// recordTool traces one tool call outcome as the gateway reported it.
func (a *Activities) recordTool(ctx context.Context, in CallInput, out ToolOutcome, callErr error) error {
	hitl := telemetry.Check{Name: "hitl", Passed: out.ApprovalID == "", Detail: "no approval needed or approved"}
	if out.ApprovalID != "" {
		hitl.Detail = "paused for human approval"
	}
	gw := telemetry.Check{Name: "gateway", Passed: callErr == nil && !out.IsError, Detail: "called"}
	if callErr != nil {
		gw.Detail = "refused: " + callErr.Error()
	}
	return a.trace(ctx, in.Scope, telemetry.Decision{
		Kind: telemetry.KindTool, Summary: "tool call through mcpgw", Action: in.Step.Tool,
		Confidence: 1, Checks: []telemetry.Check{{Name: "tool_registry", Passed: in.Risk != "", Detail: "risk=" + in.Risk}, hitl, gw},
	})
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
