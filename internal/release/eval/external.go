package eval

import (
	"context"
	"errors"
	"maps"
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

// split returns the cases SURYA runs itself, and a failed result for each external agent without
// any case: nothing would show what it does.
func split(pack *contracts.Pack) ([]contracts.EvalCase, []release.EvalResult) {
	var cases []contracts.EvalCase
	var ungraded []release.EvalResult
	seen := map[string]bool{}
	for _, c := range pack.Evals {
		if !pack.Agents[c.Agent].External() {
			cases = append(cases, c)
		}
		seen[c.Agent] = true
	}
	for _, name := range slices.Sorted(maps.Keys(pack.Agents)) {
		if pack.Agents[name].External() && !seen[name] {
			ungraded = append(ungraded, release.EvalResult{Name: name, Kind: "regression", Detail: "an external agent needs at least one evaluation case"})
		}
	}
	return cases, ungraded
}

// tickets are the cases of the pack's external agents.
func tickets(pack *contracts.Pack) []runs.Ticket {
	var out []runs.Ticket
	for i, c := range pack.Evals {
		if pack.Agents[c.Agent].External() {
			out = append(out, runs.Ticket{Case: c.Name, Agent: c.Agent, Goal: c.Goal, Index: i})
		}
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
	want := tickets(pack)
	if len(list) != len(want) {
		return Graded{}, temporal.NewNonRetryableApplicationError("the evaluation's tickets do not match its release", "Stale", nil)
	}
	out := Graded{Results: []release.EvalResult{}}
	for i, o := range list {
		r := release.EvalResult{Name: want[i].Case, Kind: "regression"}
		switch {
		case o.Index != want[i].Index:
			return Graded{}, temporal.NewNonRetryableApplicationError("the evaluation's tickets do not match its release", "Stale", nil)
		case !o.Over:
			out.Waiting++
			continue
		case !o.Started:
			r.Detail = "the agent did not run this case in time"
		case o.State == runs.StateWorking:
			r.Detail = "the agent did not finish this case in time"
		default:
			r.Passed, r.Detail = Judge(pack.Evals[o.Index], &suryav1.AgentRunResult{
				ToolCalls: o.Calls, ProposedCalls: o.Proposals, State: o.State, Answer: o.Answer,
			})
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
