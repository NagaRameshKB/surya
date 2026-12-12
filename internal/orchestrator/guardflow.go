package orchestrator

import (
	"go.temporal.io/sdk/workflow"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/sentinel"
)

// guardState is the run's flow as the sentinel sees it, kept in workflow state.
type guardState struct {
	flow  sentinel.Flow
	score float64
}

func newGuard(in *suryav1.AgentRunInput, chain []string) *guardState {
	return &guardState{flow: sentinel.Flow{
		Allowed: in.GetAllowedTools(), Chain: chain,
		Segments: []sentinel.Segment{{Kind: sentinel.KindGoal, Text: in.GetGoal(), Peer: in.GetExternal()}},
	}}
}

func (g *guardState) add(s sentinel.Segment) { g.flow.Segments = append(g.flow.Segments, s) }

func chainOf(links []*suryav1.DelegationLink) []string {
	out := make([]string, 0, len(links))
	for _, l := range links {
		out = append(out, l.GetAgent())
	}
	return out
}

// guard runs the Tier-B guard. A flag makes every later tool call need a human; a guard
// failure is treated as a flag (fail closed for actions, M0 failure mode). It returns a
// non-empty reason when the run must be quarantined.
func (w Workflows) guard(ctx workflow.Context, s *Scope, g *guardState, stage string) string {
	var out GuardOutcome
	err := workflow.ExecuteActivity(ctx, acts.Guard, GuardInput{Scope: *s, Flow: g.flow, Prev: g.score, Stage: stage}).Get(ctx, &out)
	if err != nil {
		s.ForceHITL = true
		return ""
	}
	g.score = max(g.score, out.Score)
	switch out.Action {
	case ActQuarantine:
		return stage
	case ActFlag:
		s.ForceHITL = true
	}
	return ""
}

// quarantine ends the run as failed, then halts it platform-wide through the kill switch.
func (w Workflows) quarantine(ctx workflow.Context, finish func(string, string, string) (*suryav1.AgentRunResult, error),
	s Scope, stage string,
) (*suryav1.AgentRunResult, error) {
	res, err := finish(StateFailed, "", "quarantined by sentinel at "+stage)
	dctx, _ := workflow.NewDisconnectedContext(ctx)
	_ = workflow.ExecuteActivity(dctx, acts.Suspend, SuspendInput{Scope: s, Reason: "sentinel quarantine at " + stage}).Get(dctx, nil)
	return res, err
}
