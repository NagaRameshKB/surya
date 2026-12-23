package llmgw

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/llmgw/budget"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// agentAuthz answers with a fixed registered agent and keeps the resource it was asked about.
type agentAuthz struct {
	agent authz.Agent
	asked authz.Resource
}

func (a *agentAuthz) Decide(_ context.Context, _ string, res authz.Resource) (authz.Decision, error) {
	a.asked = res
	return authz.Decision{Allow: res.Agent == "" || res.Agent == a.agent.Name || a.agent.Name == "", Agent: a.agent}, nil
}

// The name and prompt of a registered agent come from its login, not from the request.
func TestRegisteredAgentIsTakenFromTheLogin(t *testing.T) {
	f := newGW(t)
	az, fp := &agentAuthz{agent: authz.Agent{Name: "refunds"}}, &fakePrompts{text: "You are refunds."}
	f.gw.Authz, f.gw.Prompts = az, fp
	c := userCall("one")
	if _, err := f.gw.Invoke(f.ctx, c, nil); err != nil || fp.n != 0 || f.local.last.System != "" {
		t.Fatalf("no prompt in the record: %v, %d loads, %q", err, fp.n, f.local.last.System)
	}
	if got := f.audit.events[0].ev.Payload["agent"]; got != "refunds" {
		t.Fatalf("audited as %v", got)
	}
	az.agent.HasPrompt = true
	if _, err := f.gw.Invoke(f.ctx, userCall("two"), nil); err != nil || f.local.last.System != "You are refunds." {
		t.Fatalf("reviewed prompt not used: %v %q", err, f.local.last.System)
	}
	c.Agent, c.Tools = "payroll", []ToolDef{{Name: "pay__read"}, {Name: "tax"}}
	f.ctx = tenancy.WithRun(f.ctx, "run-1")
	if _, err := f.gw.Invoke(f.ctx, c, nil); !errors.Is(err, ErrForbidden) || az.asked.Agent != "payroll" {
		t.Fatalf("another name: %v, policy asked about %q", err, az.asked.Agent)
	}
	if !slices.Equal(az.asked.Functions, []string{"pay__read", "tax"}) || az.asked.RunID != "run-1" {
		t.Fatalf("the policy did not see the offered tools and the run: %+v", az.asked)
	}
	c.Tools = nil
	// The orchestrator names its own helper agents; the policy checks its identity only.
	p, _ := tenancy.From(f.ctx)
	p.Roles = []string{tenancy.RoleAgentRuntime}
	c.Agent = "judge"
	if _, err := f.gw.Invoke(tenancy.WithPrincipal(context.Background(), p), c, nil); err != nil || az.asked.Agent != "" {
		t.Fatalf("in process: %v, policy asked about %q", err, az.asked.Agent)
	}
}

// stoppedAgent is a kill switch that stopped one agent.
type stoppedAgent string

func (s stoppedAgent) Halted(ctx context.Context) error {
	if tenancy.AgentFrom(ctx) == string(s) {
		return ErrHalted
	}
	return nil
}

// The off switch applies to the agent of the login, before anything is audited or reserved.
func TestStoppedAgentReachesNoModel(t *testing.T) {
	f := newGW(t)
	az := &agentAuthz{agent: authz.Agent{Name: "refunds"}}
	f.gw.Authz, f.gw.Failover.Halt = az, stoppedAgent("refunds")
	if _, err := f.gw.Invoke(f.ctx, userCall("one"), nil); !errors.Is(err, ErrHalted) || len(f.audit.events) != 0 {
		t.Fatalf("stopped agent: %v, %d audit records", err, len(f.audit.events))
	}
	az.agent.Name = "triage"
	if _, err := f.gw.Invoke(f.ctx, userCall("one"), nil); err != nil {
		t.Fatalf("another agent: %v", err)
	}
}

type fakeRuns struct{ err error }

func (f *fakeRuns) Live(context.Context, authz.Agent, int) error { return f.err }

// An agent held to its record spends its own budget, and a run that is over gets nothing, not
// even a cached answer.
func TestRunAndBudgetOfTheRecord(t *testing.T) {
	f := newGW(t)
	a := authz.Agent{Registration: "required", Name: "refunds", MonthMicroUSD: 200, RunMicroUSD: 20}
	f.gw.Authz = &agentAuthz{agent: a}
	if _, err := f.gw.Invoke(f.ctx, userCall("one"), nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no run registry: %v", err)
	}
	r := &fakeRuns{}
	f.gw.Runs = r
	if _, err := f.gw.Invoke(f.ctx, userCall("one"), nil); err != nil || f.budget.payer != (budget.Agent{Name: "refunds", MonthLimit: 200, RunLimit: 20}) {
		t.Fatalf("%v, paid by %+v", err, f.budget.payer)
	}
	for _, c := range []struct{ got, want error }{
		{runs.ErrOver, ErrRunEnded}, {runs.ErrOver, ErrForbidden}, {runs.ErrNotFound, ErrForbidden}, {runs.ErrUnavailable, ErrUnavailable},
	} {
		r.err = c.got
		if res, err := f.gw.Invoke(f.ctx, userCall("one"), nil); !errors.Is(err, c.want) || res.CacheHit {
			t.Errorf("%v: %v", c.got, err)
		}
	}
	a.Registration = "report"
	f.gw.Authz = &agentAuthz{agent: a}
	if _, err := f.gw.Invoke(f.ctx, userCall("two"), nil); err != nil || f.budget.payer.Name != "" {
		t.Fatalf("report environment: %v, paid by %+v", err, f.budget.payer)
	}
}
