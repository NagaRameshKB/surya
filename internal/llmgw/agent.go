package llmgw

import (
	"context"
	"errors"
	"fmt"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// authorize checks llm.invoke and settles which agent is calling. For a login that belongs to
// a registered agent, the name and the prompt come from the reviewed record, never from the
// request: c.Agent becomes the agent whose verified prompt is loaded ("" when its record has
// none), and the returned name is the one to account the call to.
func (g *Gateway) authorize(ctx context.Context, pr tenancy.Principal, c *Call) (string, error) {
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
		return "", errors.Join(ErrUnavailable, err)
	}
	if !d.Allow {
		return "", fmt.Errorf("%w: %v", ErrForbidden, d.Reasons)
	}
	name := c.Agent
	if !inProcess && d.Agent.Name != "" {
		name, c.Agent = d.Agent.Name, ""
		if d.Agent.HasPrompt {
			c.Agent = name
		}
	}
	return name, nil
}
