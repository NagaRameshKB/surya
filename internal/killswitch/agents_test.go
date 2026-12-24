package killswitch

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

// agentCtx is a call of the external agent name, as a gateway marks it.
func agentCtx(name string) context.Context {
	return tenancy.WithAgent(op("svc-"+name, "dev", "", "agent_client"), name)
}

func (r *rig) agentsKV(t *testing.T) jetstream.KeyValue {
	t.Helper()
	js, err := jetstream.New(r.nc)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(context.Background(), BucketAgents)
	if err != nil {
		t.Fatal(err)
	}
	return kv
}

func TestAgentStopAndResumeByASecondPerson(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	var ended []string
	r.ctl.cfg.EndRuns = func(_ context.Context, agent string, halt func(string) error) error {
		ended = append(ended, agent)
		return halt(runA)
	}
	ann, bob := op("ann", "dev", "pwd", "operator"), op("bob", "dev", "pwd", "operator")
	call, stop := r.sw.BindRun(agentCtx("refunds"))
	defer stop()
	other, stopOther := r.sw.BindRun(agentCtx("triage"))
	defer stopOther()
	if err := r.ctl.ResumeAgent(bob, "refunds", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resumed an agent that is not stopped: %v", err)
	}
	if _, err := r.ctl.HaltAgent(ann, "refunds", "wrong refunds"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-call.Done():
	case <-time.After(time.Second):
		t.Fatal("the call in progress was not cancelled")
	}
	if err := context.Cause(call); !errors.Is(err, ErrAgentHalted) || Scope(err) != ScopeAgent {
		t.Fatalf("cause %v, scope %s", err, Scope(err))
	}
	if other.Err() != nil || r.sw.Halted(agentCtx("triage")) != nil || !running(r)() {
		t.Fatal("stopping one agent reached another")
	}
	// SURYA's own agents are known by their principal, without a gateway's mark.
	if err := r.sw.Halted(op("agent:refunds", "dev", "", "agent_runtime")); !errors.Is(err, ErrAgentHalted) {
		t.Fatalf("built-in agent: %v", err)
	}
	prod := mustP(op("svc", "prod", "", "agent_client"))
	prod.EnvironmentID = "33333333-3333-4333-8333-333333333333"
	inProd := tenancy.WithAgent(tenancy.WithPrincipal(context.Background(), prod), "refunds")
	if agentKeyFrom(inProd) == "" || r.sw.Halted(inProd) != nil {
		t.Fatal("the stop reached another environment")
	}
	// Someone else stopping it again must not let ann resume her own stop.
	if _, err := r.ctl.HaltAgent(bob, "refunds", "me too"); err != nil {
		t.Fatal(err)
	}
	if hs := r.sw.AgentHalts(tenantA, envA); len(hs) != 1 || hs[0].StoppedBy != "ann" || hs[0].Reason != "wrong refunds" || hs[0].StoppedAt.IsZero() {
		t.Fatalf("listed %+v", hs)
	}
	if err := r.ctl.ResumeAgent(ann, "refunds", "mine"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("resumed by the person who stopped it: %v", err)
	}
	if len(ended) != 0 {
		t.Fatal("a refused resume ended runs")
	}
	if err := r.ctl.ResumeAgent(bob, "refunds", "fixed"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the agent to run", time.Second, func() bool { return r.sw.Halted(agentCtx("refunds")) == nil })
	if len(ended) != 1 || !errors.Is(r.sw.Check(RunKey(tenantA, envA, runA)), ErrRunHalted) {
		t.Fatalf("a run of before the stop goes on: ended %v", ended)
	}
	if !slices.Contains(r.au.types(), "killswitch.agent.resume") || len(r.sw.AgentHalts(tenantA, envA)) != 0 {
		t.Fatal("resume not audited, or still listed")
	}
}

func TestResumeAgentFailsClosed(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	ann, bob := op("ann", "prod", "mfa", "operator"), op("bob", "prod", "mfa", "tenant_admin")
	r.au.fail.Store(true) // a stop never waits for the ledger, a resume does
	if rc, err := r.ctl.HaltAgent(ann, "refunds", "x"); err != nil || !rc.AuditPending {
		t.Fatalf("stop without the ledger: %+v %v", rc, err)
	}
	if err := r.ctl.ResumeAgent(bob, "refunds", "x"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("resume without the ledger: %v", err)
	}
	r.au.fail.Store(false)
	r.ctl.cfg.EndRuns = func(context.Context, string, func(string) error) error { return errors.New("database down") }
	if err := r.ctl.ResumeAgent(bob, "refunds", "x"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("resume with old runs open: %v", err)
	}
	r.ctl.cfg.EndRuns = nil
	if err := r.ctl.ResumeAgent(op("bob", "prod", "pwd", "tenant_admin"), "refunds", "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("prod without MFA: %v", err)
	}
	waitFor(t, "the stop", time.Second, func() bool { return r.sw.Halted(agentCtx("refunds")) != nil })
	for name, err := range map[string]error{
		"no principal": r.ctl.ResumeAgent(context.Background(), "refunds", "x"),
		"viewer":       second(r.ctl.HaltAgent(op("v", "dev", "mfa", "viewer"), "refunds", "x")),
		"the agent":    second(r.ctl.HaltAgent(agentCtx("refunds"), "refunds", "x")),
	} {
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := r.ctl.HaltAgent(ann, "a.b", "x"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("a name no agent can have: %v", err)
	}
}

func second(_ Receipt, err error) error { return err }

// A writer on NATS without the halt key cannot resume an agent: not by replaying an old signed
// resume, not with another agent's, not by deleting the stop. A fresh process agrees.
func TestStoppedAgentSurvivesReplayAndDelete(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	ctx, kv := context.Background(), r.agentsKV(t)
	ann, bob := op("ann", "dev", "pwd", "operator"), op("bob", "dev", "pwd", "operator")
	cycle := func(agent string) []byte {
		t.Helper()
		if _, err := r.ctl.HaltAgent(ann, agent, "x"); err != nil {
			t.Fatal(err)
		}
		if err := r.ctl.ResumeAgent(bob, agent, "x"); err != nil {
			t.Fatal(err)
		}
		e, err := kv.Get(ctx, AgentKey(tenantA, envA, agent))
		if err != nil {
			t.Fatal(err)
		}
		return e.Value()
	}
	old := cycle("refunds")
	stopped := func(what string) {
		t.Helper()
		fresh, err := Start(testnats.Conn(t, r.srv), NewState(r.keys, time.Second, nil), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer fresh.Close()
		waitFor(t, "a fresh process", 3*time.Second, func() bool { return fresh.Check("") == nil })
		time.Sleep(100 * time.Millisecond)
		for name, s := range map[string]*Switch{"running": r.sw, "fresh": fresh} {
			if !errors.Is(s.Halted(agentCtx("refunds")), ErrAgentHalted) {
				t.Fatalf("%s: the agent works again in the %s process", what, name)
			}
		}
	}
	if _, err := r.ctl.HaltAgent(ann, "refunds", "x"); err != nil {
		t.Fatal(err)
	}
	key := AgentKey(tenantA, envA, "refunds")
	for what, val := range map[string][]byte{"replay": old, "another agent's resume": cycle("triage"), "garbage": []byte("x")} {
		if _, err := kv.Put(ctx, key, val); err != nil {
			t.Fatal(err)
		}
		stopped(what)
	}
	if err := r.ctl.ResumeAgent(bob, "refunds", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resumed a stop nobody signed: %v", err)
	}
	if err := kv.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	stopped("delete")
	cycle("refunds") // stopping it again gives it an author, and then it can be resumed
	waitFor(t, "a genuine resume", time.Second, func() bool { return r.sw.Halted(agentCtx("refunds")) == nil })
}

// Writes for other agents move the stream on; a resume must land with a sequence number that
// every process accepts.
func TestAgentsAreResumedConcurrently(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	names, errs := []string{"a", "b", "c", "d"}, make(chan error, 4)
	for _, n := range names {
		if _, err := r.ctl.HaltAgent(op("ann", "dev", "pwd", "operator"), n, "x"); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range names {
		go func() {
			err := r.ctl.ResumeAgent(op("bob", "dev", "pwd", "operator"), n, "x")
			for i := 0; err != nil && i < 20; i++ { // refused under contention, never half done
				err = r.ctl.ResumeAgent(op("bob", "dev", "pwd", "operator"), n, "x")
			}
			errs <- err
		}()
	}
	for range names {
		if err := <-errs; err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	}
	waitFor(t, "all four to run", time.Second, func() bool { return len(r.sw.AgentHalts(tenantA, envA)) == 0 })
}

func TestEnforcerEndsTheAgentsRuns(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	cancelled := make(chan string, 4)
	enf := &Enforcer{State: r.sw.State, Fx: Effects{
		AgentRuns: func(ctx context.Context, agent string) ([]string, error) {
			p, err := tenancy.From(ctx)
			if err != nil || p.TenantID != tenantA || p.EnvironmentID != envA || agent != "refunds" {
				t.Errorf("asked for %q as %+v", agent, p)
			}
			return []string{"r1", "r2"}, nil
		},
		RevokeTask: func(_ context.Context, id string) (int, error) { cancelled <- id; return 1, nil },
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go enf.Run(ctx, r.nc)
	time.Sleep(200 * time.Millisecond) // the enforcer sees new values only
	if _, err := r.ctl.HaltAgent(op("ann", "dev", "pwd", "operator"), "refunds", "x"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-cancelled:
		case <-time.After(2 * time.Second):
			t.Fatal("leases of the agent's runs not revoked")
		}
	}
	if err := (&Enforcer{}).HaltAgent(ctx, RunRef{}, "x"); err != nil {
		t.Fatal(err)
	}
}

// A stop by the sentinel is resumed by a security reviewer and nobody else.
func TestAutomaticStopNeedsSecurity(t *testing.T) {
	r := newRig(t, true)
	waitFor(t, "running", 3*time.Second, running(r))
	if _, err := r.ctl.StopAgent(agentCtx("refunds"), "refunds", "sentinel", "3 runs looked hijacked"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the stop", time.Second, func() bool { return r.sw.Halted(agentCtx("refunds")) != nil })
	if hs := r.sw.AgentHalts(tenantA, envA); len(hs) != 1 || !hs[0].Automatic || hs[0].StoppedBy != "sentinel" {
		t.Fatalf("listed %+v", hs)
	}
	for _, role := range []string{"operator", "tenant_admin", "agent_client"} {
		if err := r.ctl.ResumeAgent(op("bob", "dev", "mfa", role), "refunds", "x"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("resumed by a %s: %v", role, err)
		}
	}
	if err := r.ctl.ResumeAgent(op("sec", "dev", "mfa", "security_reviewer"), "refunds", "looked into it"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the agent to run", time.Second, func() bool { return r.sw.Halted(agentCtx("refunds")) == nil })
	if _, err := r.ctl.HaltAgent(op("ann", "dev", "", "operator"), "refunds", "x"); err != nil {
		t.Fatal(err)
	}
	if err := r.ctl.ResumeAgent(op("sec", "dev", "mfa", "security_reviewer"), "refunds", "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a person's stop, resumed by a security reviewer: %v", err)
	}
}
