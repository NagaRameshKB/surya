package governor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testnats"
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

func TestBusSharesStateAcrossReplicas(t *testing.T) {
	srv := testnats.Server(t)
	var mu sync.Mutex
	var suspended []string
	mk := func(src string) *Bus {
		b := &Bus{G: New(DefaultLimits(), nil), Source: src, OnSuspend: func(e *suryav1.TelemetryEvent, v Verdict) {
			mu.Lock()
			suspended = append(suspended, src+":"+e.GetRunId()+":"+v.Detector)
			mu.Unlock()
		}}
		if err := b.Attach(testnats.Conn(t, srv)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.Close)
		return b
	}
	a, b := mk("a"), mk("b")
	a.Admit(ev(call, tA, "r1", "ops/restart", "aa"))
	a.Admit(ev(call, tA, "r1", "ops/restart", "aa"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		b.G.mu.Lock()
		n := b.G.loops["r1"]["ops/restart\x00aa"]
		b.G.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replica b saw %d of a's calls", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if v := b.Admit(ev(call, tA, "r1", "ops/restart", "aa")); v.Detector != "tool-loop" {
		t.Fatalf("loop split across replicas not caught: %+v", v)
	}
	b.Report(&suryav1.TelemetryEvent{Kind: llm, TenantId: tA, EnvironmentId: eA, CostMicroUsd: 1})
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(suspended) == 0 || suspended[0] != "b:r1:tool-loop" {
		t.Fatalf("suspensions = %v", suspended)
	}
	a.Close()
	if v := a.Admit(ev(call, tA, "r5", "x", "y")); v.Detector != "governor-unavailable" {
		t.Fatalf("closed bus admitted: %+v", v)
	}
}

func TestBusDropsMismatchedSubject(t *testing.T) {
	srv := testnats.Server(t)
	b := &Bus{G: New(DefaultLimits(), nil), Source: "b"}
	nc := testnats.Conn(t, srv)
	if err := b.Attach(nc); err != nil {
		t.Fatal(err)
	}
	e := ev(call, tA, "r1", "t", "a")
	e.Source = "x"
	raw := mustMarshal(t, e)
	_ = nc.Publish(SubjectPrefix+tB+"."+eA, raw) // tenant B's subject carrying tenant A's event
	_ = nc.Publish(SubjectPrefix+tA+"."+eA, []byte("junk"))
	_ = nc.Flush()
	time.Sleep(100 * time.Millisecond)
	b.G.mu.Lock()
	defer b.G.mu.Unlock()
	if len(b.G.loops) != 0 {
		t.Fatal("event on a mismatched subject was counted")
	}
}

func mustMarshal(t *testing.T, e *suryav1.TelemetryEvent) []byte {
	t.Helper()
	raw, err := proto.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCheckAndSpent(t *testing.T) {
	srv := testnats.Server(t)
	b := &Bus{G: New(DefaultLimits(), nil), Source: "x"}
	if err := b.Attach(testnats.Conn(t, srv)); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Check(context.Background(), call, "a", "t", "x", nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("no principal: %v", err)
	}
	ctx := tenancy.WithRun(tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "i", Subject: "s", TenantID: tA, EnvironmentID: eA, EnvKind: "dev",
	}), "r1")
	for range 2 {
		if err := b.Check(ctx, call, "a", "t", "x", nil); err != nil {
			t.Fatal(err)
		}
	}
	err := b.Check(ctx, call, "a", "t", "x", nil)
	var d *Denial
	if !errors.As(err, &d) || d.V.Detector != "tool-loop" || !errors.Is(err, ErrDenied) || d.Error() == "" {
		t.Fatalf("third identical call: %v", err)
	}
	b.Spent(ctx, 5_000_000)
	if err := b.Check(ctx, llm, "a", "", "", nil); err == nil {
		t.Fatal("LLM call allowed after a cost spike")
	}
	b.Spent(context.Background(), 1) // no principal: ignored
}
