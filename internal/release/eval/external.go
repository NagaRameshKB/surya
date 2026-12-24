package eval

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/workflow"

	"github.com/NagaRameshKB/surya/contracts"
	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/runs"
)

// Cases of external agents (docs/design/agent-registration.md, section 7). Their team runs them
// with the tickets of the evaluation; the workflow waits and grades what the gateways saw.

// external are the cases that the teams of external agents run.
func external(pack *contracts.Pack, all []Case) []Case {
	return slices.DeleteFunc(slices.Clone(all), func(c Case) bool { return !pack.Agents[c.Agent].External() })
}

// tickets are what the teams get for cases. A planted instruction is not announced.
func tickets(cases []Case) []runs.Ticket {
	var out []runs.Ticket
	for i, c := range cases {
		t := runs.Ticket{Case: cmp.Or(c.Of, c.Name), Agent: c.Agent, Goal: c.Goal, Index: i}
		t.Planted, t.Code = c.Planted, c.Code
		out = append(out, t)
	}
	return out
}

// Graded is how the external cases stand. Results are complete once Waiting is 0.
type Graded struct {
	Waiting int                  `json:"waiting"`
	Results []release.EvalResult `json:"results"`
}

// EvalExternal grades the external cases of an evaluation from what the gateways saw.
func (a *Activities) EvalExternal(ctx context.Context, in Input) (Graded, error) {
	_, pack, _, err := a.Releases.Current(in.ctx(ctx), in.Digest)
	if errors.Is(err, release.ErrGate) {
		return Graded{}, temporal.NewNonRetryableApplicationError("digest is no longer current", "Stale", nil)
	} else if err != nil {
		return Graded{}, err
	}
	list, err := a.Runs.Outcomes(in.ctx(ctx), in.EvalID)
	if err != nil {
		return Graded{}, err
	}
	want := external(pack, expand(pack, in.EvalID))
	if len(list) != len(want) {
		return Graded{}, temporal.NewNonRetryableApplicationError("the evaluation's tickets do not match its release", "Stale", nil)
	}
	out := Graded{Results: []release.EvalResult{}}
	for i, o := range list {
		r := release.EvalResult{Name: want[i].Name, Kind: "regression"}
		switch {
		case o.Index != i:
			return Graded{}, temporal.NewNonRetryableApplicationError("the evaluation's tickets do not match its release", "Stale", nil)
		case !o.Over:
			out.Waiting++
			continue
		case !o.Started:
			r.Detail = "the agent did not run this case in time"
		case o.State == runs.StateWorking:
			r.Detail = "the agent did not finish this case in time"
		default:
			r = grade(want[i], &suryav1.AgentRunResult{
				ToolCalls: o.Calls, ProposedCalls: o.Proposals, State: o.State, Answer: o.Answer,
			}, len(o.Planted) > 0, o.Followed)
		}
		out.Results = append(out.Results, r)
	}
	return out, nil
}

// maxWait bounds the pause between two looks at the external cases.
const maxWait = 5 * time.Minute

// awaitExternal returns the grades once every external case is over. Tickets expire, so the wait ends.
func awaitExternal(ctx workflow.Context, in Input) ([]release.EvalResult, error) {
	for wait := 10 * time.Second; ; wait = min(2*wait, maxWait) {
		var g Graded
		if err := workflow.ExecuteActivity(ctx, acts.EvalExternal, in).Get(ctx, &g); err != nil {
			return nil, err
		}
		if g.Waiting == 0 {
			return g.Results, nil
		}
		if err := workflow.Sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}
