package llmgw

import (
	"context"
	"errors"
	"fmt"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/llmgw/budget"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// authorize checks llm.invoke and settles which agent is calling. For a login that belongs to
// a registered agent, the name and the prompt come from the reviewed record, never from the
// request: c.Agent becomes the agent whose verified prompt is loaded ("" when its record has
// none), and the returned name is the one to account the call to. The returned agent is the caller itself.
func (g *Gateway) authorize(ctx context.Context, pr tenancy.Principal, c *Call) (string, authz.Agent, error) {
	res := authz.Resource{TenantID: pr.TenantID, EnvironmentID: pr.EnvironmentID, EnvKind: pr.EnvKind, RunID: tenancy.RunFrom(ctx)}
	inProcess := pr.HasRole(tenancy.RoleAgentRuntime) // the orchestrator also loads its own helpers' prompts
	if !inProcess {
		res.Agent = c.Agent
	}
	for _, t := range c.Tools {
		res.Functions = append(res.Functions, t.Name)
	}
	d, err := g.Authz.Decide(ctx, "llm.invoke", res)
	if err != nil {
		return "", d.Agent, errors.Join(ErrUnavailable, err)
	}
	if !d.Allow {
		return "", d.Agent, fmt.Errorf("%w: %v", ErrForbidden, d.Reasons)
	}
	name := c.Agent
	if !inProcess && d.Agent.Name != "" {
		name, c.Agent = d.Agent.Name, ""
		if d.Agent.HasPrompt {
			c.Agent = name
		}
	}
	return name, d.Agent, nil
}

// live refuses a call in a run that is over, before anything is served, cached answers included.
func (g *Gateway) live(ctx context.Context, a authz.Agent) error {
	if !a.Enforced() {
		return nil
	}
	if g.Runs == nil {
		return fmt.Errorf("%w: no run registry", ErrUnavailable)
	}
	switch err := g.Runs.Live(ctx, a, 0); {
	case err == nil:
		return nil
	case errors.Is(err, runs.ErrOver):
		return errors.Join(ErrRunEnded, err)
	case errors.Is(err, runs.ErrNotFound), errors.Is(err, runs.ErrForbidden):
		return errors.Join(ErrForbidden, err)
	default:
		return errors.Join(ErrUnavailable, err)
	}
}

// payer is the agent whose own budget a call also counts against.
func payer(a authz.Agent) budget.Agent {
	if !a.Enforced() {
		return budget.Agent{}
	}
	return budget.Agent{Name: a.Name, MonthLimit: a.MonthMicroUSD, RunLimit: a.RunMicroUSD}
}
