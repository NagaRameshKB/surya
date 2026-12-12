package llmgw

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	suryav1 "github.com/NagaRameshKB/surya/gen/go/surya/v1"
)

func TestPromptPin(t *testing.T) {
	f := newGW(t)
	f.gw.Prompts = &fakePrompts{text: "You are triage."}
	c := userCall("status?")
	c.Agent = "triage"
	res, err := f.gw.Invoke(f.ctx, c, nil)
	if err != nil || res.PromptSHA256 != strings.Repeat("Y", 64) {
		t.Fatalf("first call: %v %q", err, res.PromptSHA256)
	}
	c.PromptSHA256 = res.PromptSHA256
	if _, err := f.gw.Invoke(f.ctx, c, nil); err != nil {
		t.Fatalf("pinned call: %v", err)
	}
	f.gw.Prompts = &fakePrompts{text: "Redeployed prompt."}
	calls := f.local.Calls()
	if _, err := f.gw.Invoke(f.ctx, c, nil); !errors.Is(err, ErrForbidden) || f.local.Calls() != calls {
		t.Fatalf("prompt changed mid-run was served: %v", err)
	}
	c.Agent = ""
	if _, err := f.gw.Invoke(f.ctx, c, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("pin without agent: %v", err)
	}
}

type fakeGov struct {
	mu    sync.Mutex
	deny  error
	spent []int64
	kinds []suryav1.TelemetryKind
}

func (g *fakeGov) Check(_ context.Context, k suryav1.TelemetryKind, _, _, _ string, _ []string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.kinds = append(g.kinds, k)
	return g.deny
}

func (g *fakeGov) Spent(_ context.Context, c int64) {
	g.mu.Lock()
	g.spent = append(g.spent, c)
	g.mu.Unlock()
}

func TestGovernorAdmissionAndSpend(t *testing.T) {
	f := newGW(t)
	g := &fakeGov{}
	f.gw.Governor = g
	if _, err := f.gw.Invoke(f.ctx, userCall("hello"), nil); err != nil {
		t.Fatal(err)
	}
	if len(g.spent) != 1 || g.spent[0] <= 0 || g.kinds[0] != suryav1.TelemetryKind_TELEMETRY_KIND_LLM_CALL {
		t.Fatalf("spend not reported: %+v", g)
	}
	g.deny = errors.New("cost-spike")
	calls := f.local.Calls()
	if _, err := f.gw.Invoke(f.ctx, userCall("again please"), nil); !errors.Is(err, ErrThrottled) || f.local.Calls() != calls {
		t.Fatalf("throttled call reached the provider: %v", err)
	}
}

// stallProvider blocks until its context ends, like an upstream that stopped sending.
type stallProvider struct{ started chan struct{} }

func (s stallProvider) Complete(ctx context.Context, _ Request) (Response, error) {
	close(s.started)
	<-ctx.Done()
	return Response{}, ctx.Err()
}

func (s stallProvider) Stream(ctx context.Context, r Request, _ func(Chunk) error) (Response, error) {
	return s.Complete(ctx, r)
}

// binder is a minimal kill switch: Trip halts and cancels every bound context.
type binder struct {
	mu      sync.Mutex
	halted  bool
	cancels []context.CancelCauseFunc
}

func (b *binder) Halted(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.halted {
		return errors.New("halted")
	}
	return nil
}

func (b *binder) BindRun(ctx context.Context) (context.Context, context.CancelFunc) {
	c, cancel := context.WithCancelCause(ctx)
	b.mu.Lock()
	b.cancels = append(b.cancels, cancel)
	b.mu.Unlock()
	return c, func() { cancel(nil) }
}

func (b *binder) Trip() {
	b.mu.Lock()
	b.halted = true
	for _, c := range b.cancels {
		c(errors.New("halted"))
	}
	b.mu.Unlock()
}

func TestHaltCancelsStalledCall(t *testing.T) {
	f := newGW(t)
	sp := stallProvider{started: make(chan struct{})}
	e := f.gw.Models["local"]
	e.Provider = sp
	f.gw.Models["local"] = e
	b := &binder{}
	f.gw.Failover.Halt = b
	done := make(chan error, 1)
	go func() { _, err := f.gw.Invoke(f.ctx, userCall("x"), nil); done <- err }()
	<-sp.started
	start := time.Now()
	b.Trip()
	select {
	case err := <-done:
		if !errors.Is(err, ErrHalted) {
			t.Fatalf("stalled call ended with %v, want ErrHalted", err)
		}
		t.Logf("stalled call stopped %v after the halt", time.Since(start))
	case <-time.After(100 * time.Millisecond):
		t.Fatal("stalled call not stopped within 100 ms of the halt")
	}
}
