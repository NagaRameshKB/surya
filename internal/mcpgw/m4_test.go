package mcpgw_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// halter is a minimal kill switch keyed by run id ("*" = global).
type halter struct {
	mu      sync.Mutex
	halted  map[string]bool
	cancels map[string][]context.CancelCauseFunc
}

func newHalter() *halter {
	return &halter{halted: map[string]bool{}, cancels: map[string][]context.CancelCauseFunc{}}
}

func (h *halter) Halted(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.halted["*"] {
		return killswitch.ErrGlobalHalt
	}
	if h.halted[tenancy.RunFrom(ctx)] {
		return killswitch.ErrRunHalted
	}
	if h.halted["agent "+tenancy.AgentFrom(ctx)] {
		return killswitch.ErrAgentHalted
	}
	return nil
}

func (h *halter) BindRun(ctx context.Context) (context.Context, context.CancelFunc) {
	c, cancel := context.WithCancelCause(ctx)
	h.mu.Lock()
	h.cancels[tenancy.RunFrom(ctx)] = append(h.cancels[tenancy.RunFrom(ctx)], cancel)
	h.mu.Unlock()
	return c, func() { cancel(nil) }
}

func (h *halter) halt(run string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.halted[run] = true
	for k, cs := range h.cancels {
		if run == "*" || k == run {
			for _, c := range cs {
				c(killswitch.ErrRunHalted)
			}
		}
	}
}

type gov struct{ deny bool }

func (g gov) Check(context.Context, suryav1.TelemetryKind, string, string, string, []string) error {
	if g.deny {
		return errors.New("tool-loop")
	}
	return nil
}

func readArgs() map[string]any {
	return map[string]any{"arguments": map[string]any{"service": "checkout"}}
}

func agentArgs(run string, extra map[string]string) map[string]any {
	m := map[string]any{
		"arguments": map[string]any{"service": "checkout"}, "_meta.dev.surya/onBehalfOf": "alice",
		"_meta.dev.surya/runId": run,
	}
	for k, v := range extra {
		m["_meta."+k] = v
	}
	return m
}

func TestHaltedCallsAreRefused(t *testing.T) {
	f := newFx(t)
	h := newHalter()
	f.gw.Halt = h
	agent := f.ctx("dev", "agent:triage", "", "agent_runtime")
	h.halt("run-1")
	if o := f.send(agent, "demo-ops", "tools/call", "read_metrics", agentArgs("run-1", nil), nil); o.code() != -32014 || o.Error.Data["scope"] != "run" {
		t.Fatalf("halted run called a tool or no run scope: %+v", o.Error)
	}
	if o := f.send(agent, "demo-ops", "tools/call", "read_metrics", agentArgs("run-2", nil), nil); o.code() != 0 {
		t.Fatalf("other run refused: %+v", o.Error)
	}
	h.halt("*")
	if o := f.send(f.ctx("dev", "alice", "pwd", "operator"), "demo-ops", "tools/call", "read_metrics", readArgs(), nil); o.code() != -32014 || o.Error.Data["scope"] != "platform" {
		t.Fatalf("global halt ignored or no platform scope: %+v", o.Error)
	}
	if f.up.calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", f.up.calls)
	}
}

// The off switch of an agent applies to the agent its login belongs to, whatever it sends.
func TestStoppedAgentIsRefused(t *testing.T) {
	f := newFx(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	name := "refunds"
	az.Agents = func(context.Context) (authz.Agent, error) {
		return authz.Agent{Registration: "report", Name: name, External: true}, nil
	}
	h := newHalter()
	f.gw.Authz, f.gw.Halt = az, h
	h.halt("agent refunds")
	bot := f.ctx("dev", "svc", "", "agent_client")
	if o := f.send(bot, "demo-ops", "tools/call", "read_metrics", readArgs(), nil); o.code() != -32014 || o.Error.Data["scope"] != "agent" || f.up.calls != 0 {
		t.Fatalf("a stopped agent called a tool: %+v, %d upstream calls", o.Error, f.up.calls)
	}
	name = "triage"
	if o := f.send(bot, "demo-ops", "tools/call", "read_metrics", readArgs(), nil); o.code() != 0 {
		t.Fatalf("another agent: %+v", o.Error)
	}
}

func TestHaltCancelsInFlightCallAndRevokesLease(t *testing.T) {
	f := newFx(t)
	h := newHalter()
	f.gw.Halt = h
	f.up.mode = "stall"
	agent := f.ctx("dev", "agent:triage", "", "agent_runtime")
	done := make(chan rpcOut, 1)
	go func() { done <- f.send(agent, "demo-ops", "tools/call", "read_metrics", agentArgs("run-9", nil), nil) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.up.mu.Lock()
		n := f.up.calls
		f.up.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("call never reached upstream")
		}
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	h.halt("run-9")
	select {
	case o := <-done:
		if o.code() != -32014 || o.Error.Data["scope"] != "run" {
			t.Fatalf("in-flight call ended with %+v", o.Error)
		}
		t.Logf("in-flight tool call stopped %v after the halt", time.Since(start))
	case <-time.After(100 * time.Millisecond):
		t.Fatal("in-flight tool call not stopped within 100 ms")
	}
	if f.backend.issued != 1 || f.backend.revoked != 1 {
		t.Fatalf("lease issued %d revoked %d", f.backend.issued, f.backend.revoked)
	}
}

func TestGovernorRefusal(t *testing.T) {
	f := newFx(t)
	f.gw.Governor = gov{deny: true}
	if o := f.send(f.ctx("dev", "alice", "pwd", "operator"), "demo-ops", "tools/call", "read_metrics", readArgs(), nil); o.code() != -32015 || f.up.calls != 0 {
		t.Fatalf("governor refusal: %+v", o.Error)
	}
}

func TestSentinelFlagForcesHITLOnReads(t *testing.T) {
	f := newFx(t)
	agent := f.ctx("dev", "agent:triage", "", "agent_runtime")
	flag := map[string]string{"dev.surya/forceHitl": "true"}
	if o := f.send(agent, "demo-ops", "tools/call", "read_metrics", agentArgs("run-3", flag), nil); o.code() != -32010 || f.up.calls != 0 {
		t.Fatalf("flagged read ran without a human: %+v", o.Error)
	}
	user := map[string]any{"arguments": map[string]any{"service": "checkout"}, "_meta.dev.surya/forceHitl": "false"}
	if o := f.send(f.ctx("dev", "alice", "pwd", "operator"), "demo-ops", "tools/call", "read_metrics", user, nil); o.code() != 0 {
		t.Fatalf("plain read: %+v", o.Error)
	}
}
