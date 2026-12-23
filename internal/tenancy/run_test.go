package tenancy

import (
	"context"
	"testing"
)

// The agent of a call is the one the gateway resolved; only SURYA's own agents are known by
// their principal, and nobody else can pose as one with a subject that looks like it.
func TestAgentFrom(t *testing.T) {
	as := func(sub string, roles ...string) context.Context {
		return WithPrincipal(context.Background(), Principal{
			Issuer: "https://idp", Subject: sub, TenantID: "11111111-1111-4111-8111-111111111111",
			EnvironmentID: "22222222-2222-4222-8222-222222222222", EnvKind: "dev", Roles: roles,
		})
	}
	for name, c := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"no principal":             {context.Background(), ""},
		"built-in":                 {as("agent:triage", RoleAgentRuntime), "triage"},
		"look-alike subject":       {as("agent:triage", "operator"), ""},
		"other runtime":            {as("worker", RoleAgentRuntime), ""},
		"resolved from the login":  {WithAgent(as("svc", "agent_client"), "refunds"), "refunds"},
		"resolved over the runner": {WithAgent(as("agent:a", RoleAgentRuntime), "b"), "b"},
		"nothing resolved":         {WithAgent(as("agent:a", RoleAgentRuntime), ""), "a"},
	} {
		if got := AgentFrom(c.ctx); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if RunFrom(WithRun(context.Background(), "r")) != "r" || RunFrom(context.Background()) != "" {
		t.Error("run id")
	}
}
