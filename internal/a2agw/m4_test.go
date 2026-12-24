package a2agw

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/governor"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type fakeHalt struct{ halted bool }

func (f *fakeHalt) Halted(context.Context) error {
	if f.halted {
		return errors.New("halted")
	}
	return nil
}

// agentHalt is a kill switch that stopped one agent.
type agentHalt string

func (a agentHalt) Halted(ctx context.Context) error {
	return (&fakeHalt{halted: tenancy.AgentFrom(ctx) == string(a)}).Halted(ctx)
}

// realGov runs the real governor without a bus.
type realGov struct{ g *governor.Governor }

func newGov() realGov {
	g := governor.New(governor.DefaultLimits(), nil)
	g.SetHealthy(true)
	return realGov{g}
}

func (r realGov) Check(ctx context.Context, k suryav1.TelemetryKind, agent, tool, args string, chain []string) error {
	ev, err := governor.Event(ctx, k)
	if err != nil {
		return err
	}
	ev.Agent, ev.Tool, ev.ArgsSha256, ev.Chain = agent, tool, args, chain
	if v := r.g.Admit(ev); !v.Allowed() {
		return errors.New(v.Detector)
	}
	return nil
}

func withChain(chain string) string {
	return `{"message":{"metadata":{"dev.surya/delegation":` + chain + `},"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]}}`
}

func TestSendRefusedWhileHalted(t *testing.T) {
	f := newA2A(t)
	f.srv.Halt = &fakeHalt{halted: true}
	code, body := f.do(f.as("dev", "peer-1", "operator"), "POST", "/message:send", msg, "1.0")
	if code != http.StatusServiceUnavailable || !strings.Contains(errReason(body), "HALTED") || len(f.runs.started) != 0 {
		t.Fatalf("halted send = %d %v", code, body)
	}
	f.srv.Halt = agentHalt(f.srv.Agent) // only this agent is stopped
	if code, body := f.do(f.as("dev", "peer-1", "operator"), "POST", "/message:send", msg, "1.0"); code != http.StatusServiceUnavailable || len(f.runs.started) != 0 {
		t.Fatalf("send to a stopped agent = %d %v", code, body)
	}
	f.srv.Halt = nil // not configured: fail closed
	if code, _ := f.do(f.as("dev", "peer-1", "operator"), "POST", "/message:send", msg, "1.0"); code != http.StatusServiceUnavailable {
		t.Fatalf("no kill switch configured = %d", code)
	}
}

func TestDelegationChainLimits(t *testing.T) {
	f := newA2A(t)
	peer := f.as("dev", "agent:billing", "operator")
	if code, body := f.do(peer, "POST", "/message:send", withChain(`["agent:intake"]`), "1.0"); code != http.StatusOK {
		t.Fatalf("one hop = %d %v", code, body)
	}
	started := f.runs.started[0]
	if d := started.GetDelegation(); len(d) != 2 || d[0].GetAgent() != "agent:intake" || d[1].GetAgent() != "agent:billing" {
		t.Fatalf("chain not recorded with the authenticated peer appended: %v", d)
	}
	if code, body := f.do(peer, "POST", "/message:send", withChain(`["triage"]`), "1.0"); code != http.StatusTooManyRequests {
		t.Fatalf("cycle back to triage = %d %v", code, body)
	}
	if code, _ := f.do(peer, "POST", "/message:send", withChain(`["a","b","c"]`), "1.0"); code != http.StatusTooManyRequests {
		t.Fatalf("depth 4 = %d", code)
	}
	for _, bad := range []string{`["a","b","c","d","e","f","g","h","i"]`, `["bad name"]`, `"x"`} {
		if code, _ := f.do(peer, "POST", "/message:send", withChain(bad), "1.0"); code != http.StatusBadRequest {
			t.Fatalf("chain %s = %d", bad, code)
		}
	}
	f.srv.Governor = nil
	if code, _ := f.do(peer, "POST", "/message:send", msg, "1.0"); code != http.StatusTooManyRequests {
		t.Fatalf("no governor configured = %d", code)
	}
}

func errReason(body map[string]any) string {
	b, _ := body["error"].(map[string]any)
	ds, _ := b["details"].([]any)
	var out []string
	for _, d := range ds {
		if m, ok := d.(map[string]any); ok {
			r, _ := m["reason"].(string)
			out = append(out, r)
		}
	}
	return strings.Join(out, ",")
}
