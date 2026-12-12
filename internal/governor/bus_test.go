package governor

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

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
