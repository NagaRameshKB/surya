package governor

import (
	"fmt"
	"sync"
	"testing"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

const (
	tA = "11111111-1111-4111-8111-111111111111"
	tB = "55555555-5555-4555-8555-555555555555"
	eA = "22222222-2222-4222-8222-222222222222"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func gov(t *testing.T) (*Governor, *clock) {
	t.Helper()
	ck := &clock{t: time.Unix(1_800_000_000, 0)}
	g := New(DefaultLimits(), ck.now)
	g.SetHealthy(true)
	return g, ck
}

func ev(kind suryav1.TelemetryKind, tenant, run, tool, args string) *suryav1.TelemetryEvent {
	return &suryav1.TelemetryEvent{Kind: kind, TenantId: tenant, EnvironmentId: eA, Agent: "ops", RunId: run, Tool: tool, ArgsSha256: args}
}

const (
	start = suryav1.TelemetryKind_TELEMETRY_KIND_RUN_START
	call  = suryav1.TelemetryKind_TELEMETRY_KIND_TOOL_CALL
	llm   = suryav1.TelemetryKind_TELEMETRY_KIND_LLM_CALL
	deleg = suryav1.TelemetryKind_TELEMETRY_KIND_A2A_DELEGATE
)

func TestUnhealthyDeniesEverything(t *testing.T) {
	g := New(DefaultLimits(), nil)
	if v := g.Admit(ev(call, tA, "r", "t", "a")); v.Allowed() || v.Detector != "governor-unavailable" {
		t.Fatalf("unhealthy governor admitted: %+v", v)
	}
}

func TestTriggerStormThrottlesOnlyThatAgentAndTenant(t *testing.T) {
	g, ck := gov(t)
	for i := range 30 {
		if v := g.Admit(ev(start, tA, "", "", "")); !v.Allowed() {
			t.Fatalf("start %d refused: %+v", i, v)
		}
	}
	if v := g.Admit(ev(start, tA, "", "", "")); v.Detector != "trigger-storm" {
		t.Fatalf("31st start: %+v", v)
	}
	if v := g.Admit(ev(start, tB, "", "", "")); !v.Allowed() {
		t.Fatalf("tenant B throttled by tenant A's storm: %+v", v)
	}
	other := ev(start, tA, "", "", "")
	other.Agent = "billing"
	if v := g.Admit(other); !v.Allowed() {
		t.Fatalf("another agent throttled: %+v", v)
	}
	ck.add(2 * time.Minute)
	if v := g.Admit(ev(start, tA, "", "", "")); v.Detector != "cooldown" {
		t.Fatalf("cool-down not enforced after the window passed: %+v", v)
	}
	ck.add(4 * time.Minute)
	if v := g.Admit(ev(start, tA, "", "", "")); !v.Allowed() {
		t.Fatalf("after cool-down: %+v", v)
	}
}

func TestToolLoopSuspendsRun(t *testing.T) {
	g, _ := gov(t)
	g.Admit(ev(call, tA, "r1", "ops/restart", "aa"))
	g.Admit(ev(call, tA, "r1", "ops/restart", "bb")) // different args: not a loop
	g.Admit(ev(call, tA, "r1", "ops/restart", "aa"))
	v := g.Admit(ev(call, tA, "r1", "ops/restart", "aa"))
	if v.Action != suspend || v.Detector != "tool-loop" {
		t.Fatalf("third identical call: %+v", v)
	}
	if v := g.Admit(ev(call, tA, "r1", "ops/read", "zz")); v.Action != suspend {
		t.Fatalf("a suspended run kept working: %+v", v)
	}
	if v := g.Admit(ev(call, tA, "r2", "ops/restart", "aa")); !v.Allowed() {
		t.Fatalf("other run suspended: %+v", v)
	}
}

func TestRunFlood(t *testing.T) {
	g, _ := gov(t)
	var v Verdict
	for i := range 21 {
		v = g.Admit(ev(call, tA, "r1", "ops/read", string(rune('a'+i))))
	}
	if v.Detector != "run-flood" {
		t.Fatalf("21st call: %+v", v)
	}
	if v := g.Admit(ev(call, tA, "", "ops/read", "x")); !v.Allowed() {
		t.Fatalf("call outside a run: %+v", v)
	}
}

func TestDelegationDepthAndCycle(t *testing.T) {
	g, _ := gov(t)
	d := func(chain []string, target string) Verdict {
		e := ev(deleg, tA, "r1", target, "")
		e.Chain = chain
		return g.Admit(e)
	}
	if v := d([]string{"a"}, "b"); !v.Allowed() {
		t.Fatalf("one hop: %+v", v)
	}
	if v := d([]string{"a", "b", "c"}, "d"); !v.Allowed() {
		t.Fatalf("three hops: %+v", v)
	}
	if v := d([]string{"a", "b", "c", "d"}, "e"); v.Detector != "delegation-depth" {
		t.Fatalf("four hops: %+v", v)
	}
	if v := d([]string{"a", "b"}, "a"); v.Detector != "delegation-cycle" || v.Action != suspend {
		t.Fatalf("cycle: %+v", v)
	}
	if v := g.Admit(ev(call, tA, "r1", "x", "y")); v.Detector != "delegation-cycle" {
		t.Fatalf("run with a cycle kept working: %+v", v)
	}
	in := ev(start, tA, "r9", "", "")
	in.Chain = []string{"ops", "billing"} // inbound run of "ops" that ops started itself
	if v := g.Admit(in); v.Detector != "delegation-cycle" {
		t.Fatalf("inbound cycle: %+v", v)
	}
	if v := d([]string{""}, "b"); v.Detector != "delegation-cycle" {
		t.Fatalf("anonymous hop accepted: %+v", v)
	}
}

func TestCostSpike(t *testing.T) {
	g, ck := gov(t)
	spend := func(n int64) Verdict {
		e := ev(llm, tA, "", "", "")
		e.CostMicroUsd = n
		return g.Observe(e)
	}
	for range 10 { // steady 0.5 USD per minute
		if v := spend(500_000); !v.Allowed() {
			t.Fatalf("steady spend throttled: %+v", v)
		}
		ck.add(time.Minute)
	}
	if v := spend(2_000_000); !v.Allowed() {
		t.Fatalf("4x baseline is not a spike: %+v", v)
	}
	if v := spend(1_000_000); v.Detector != "cost-spike" {
		t.Fatalf("6x baseline: %+v", v)
	}
	if v := g.Admit(ev(llm, tA, "", "", "")); v.Detector != "cooldown" {
		t.Fatalf("LLM calls not throttled after a spike: %+v", v)
	}
	if v := g.Admit(ev(llm, tB, "", "", "")); !v.Allowed() {
		t.Fatalf("tenant B throttled: %+v", v)
	}
	ck.add(3 * time.Hour)
	if v := spend(1); !v.Allowed() {
		t.Fatalf("after idle: %+v", v)
	}
}

func TestSweepBoundsState(t *testing.T) {
	g, ck := gov(t)
	g.Admit(ev(call, tA, "old", "t", "a"))
	g.Admit(ev(start, tA, "", "", ""))
	ck.add(2 * time.Hour)
	for i := range 1100 {
		g.Admit(ev(call, tB, fmt.Sprint("new", i), "t", "a"))
	}
	if _, ok := g.loops["old"]; ok || len(g.storms) != 0 {
		t.Fatalf("idle state not swept: loops=%d storms=%d", len(g.loops), len(g.storms))
	}
}
