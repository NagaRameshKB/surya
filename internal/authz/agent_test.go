package authz

import (
	"context"
	"errors"
	"testing"
)

func TestAgentLookupIsEnforcedAndFailsClosed(t *testing.T) {
	a := newAuthz(t)
	found, fail, asked := Agent{Registration: "required"}, error(nil), 0
	a.Agents = func(context.Context) (Agent, error) { asked++; return found, fail }
	bot := ctxFor([]string{"agent_client"}, "dev", "")
	if d, err := a.Decide(bot, "llm.invoke", res("dev")); err != nil || d.Allow {
		t.Fatalf("unregistered caller: %+v %v", d, err)
	}
	found.Name = "refunds"
	if d, err := a.Decide(bot, "llm.invoke", res("dev")); err != nil || !d.Allow || d.Agent.Name != "refunds" {
		t.Fatalf("registered caller: %+v %v", d, err)
	}
	claim := res("dev")
	claim.Agent = "payroll"
	if d, err := a.Decide(bot, "run.register", claim); err != nil || d.Allow {
		t.Fatalf("another agent's name: %+v %v", d, err)
	}
	fail = errors.New("database down")
	if d, err := a.Decide(bot, "tool.call.read", res("dev")); err == nil || d.Allow {
		t.Fatalf("lookup failure: %+v %v", d, err)
	}
	asked = 0
	if d, err := a.Decide(ctxFor([]string{"viewer"}, "dev", ""), "release.read", res("dev")); err != nil || !d.Allow || asked != 0 {
		t.Fatalf("an action that is not an agent's: %+v %v, %d lookups", d, err, asked)
	}
}
