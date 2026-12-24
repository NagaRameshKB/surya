package tenancy

import (
	"context"
	"strings"
)

type (
	runKey   struct{}
	agentKey struct{}
)

// WithRun marks ctx as work for one agent run (M4). The run id scopes kill-switch halts and
// governor windows; tenant and environment still come only from the verified principal.
func WithRun(ctx context.Context, runID string) context.Context {
	return context.WithValue(ctx, runKey{}, runID)
}

// RunFrom returns the run id set by WithRun, or "".
func RunFrom(ctx context.Context) string {
	s, _ := ctx.Value(runKey{}).(string)
	return s
}

// WithAgent marks ctx as work of one agent, as the gateways resolved it from the caller's login.
func WithAgent(ctx context.Context, agent string) context.Context {
	return context.WithValue(ctx, agentKey{}, agent)
}

// AgentFrom returns the agent set by WithAgent. Without one, an agent that SURYA runs itself is
// known by its principal; otherwise "".
func AgentFrom(ctx context.Context) string {
	if s, _ := ctx.Value(agentKey{}).(string); s != "" {
		return s
	}
	if p, err := From(ctx); err == nil && p.HasRole(RoleAgentRuntime) {
		if s, ok := strings.CutPrefix(p.Subject, "agent:"); ok {
			return s
		}
	}
	return ""
}
