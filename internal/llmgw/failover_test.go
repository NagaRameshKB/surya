package llmgw

import (
	"context"
	"errors"
	"testing"
	"time"
)

var (
	err503 = &ProviderError{Status: 503, Retryable: true, Msg: "down"}
	err400 = &ProviderError{Status: 400, Msg: "bad"}
)

func TestBreakerLifecycle(t *testing.T) {
	now := time.Unix(0, 0)
	b := &Breaker{Threshold: 2, Cooldown: time.Minute, Now: func() time.Time { return now }}
	b.Failure()
	if !b.Allow() || b.State() != Closed {
		t.Fatal("one failure must not open")
	}
	b.Failure()
	if b.Allow() || b.State() != Open {
		t.Fatal("threshold must open")
	}
	now = now.Add(time.Minute)
	if !b.Allow() || b.State() != HalfOpen {
		t.Fatal("cooldown must admit a probe")
	}
	if b.Allow() {
		t.Fatal("only one probe in half-open")
	}
	b.Failure()
	if b.State() != Open || b.Allow() {
		t.Fatal("failed probe must re-open")
	}
	now = now.Add(time.Minute)
	_ = b.Allow()
	b.Success()
	if b.State() != Closed || !b.Allow() {
		t.Fatal("successful probe must close")
	}
	if nb := NewBreaker(); nb.Threshold != 5 || nb.State() != Closed {
		t.Fatal("defaults")
	}
}

func cands(ps ...*fakeProvider) []Candidate {
	out := make([]Candidate, len(ps))
	for i, p := range ps {
		out[i] = Candidate{Name: string(rune('a' + i)), Upstream: "up-" + string(rune('a'+i)), Provider: p}
	}
	return out
}

func TestFailoverBeforeFirstToken(t *testing.T) {
	a := &fakeProvider{errs: []error{err503}}
	b := &fakeProvider{reply: "from b"}
	f := &Failover{}
	resp, out, err := f.Do(context.Background(), cands(a, b), Request{}, nil)
	if err != nil || out.Served != "b" || out.Failovers != 1 || resp.Content != "from b" || b.last.Model != "up-b" {
		t.Fatalf("resp %+v out %+v err %v", resp, out, err)
	}
	var got string
	a.errs = []error{err503}
	_, out, err = f.Do(context.Background(), cands(a, b), Request{}, func(c Chunk) error { got += c.Delta; return nil })
	if err != nil || out.Served != "b" || got != "from b" {
		t.Fatalf("stream failover: %v %+v %q", err, out, got)
	}
}

func TestNoRetryAfterFirstToken(t *testing.T) {
	a := &fakeProvider{reply: "partial output", midErr: err503}
	b := &fakeProvider{reply: "should not run"}
	_, _, err := (&Failover{}).Do(context.Background(), cands(a, b), Request{}, func(Chunk) error { return nil })
	if !errors.Is(err, ErrStreamBroken) || b.Calls() != 0 {
		t.Fatalf("err %v, b calls %d", err, b.Calls())
	}
}

func TestNonRetryableStops(t *testing.T) {
	a := &fakeProvider{errs: []error{err400}}
	b := &fakeProvider{}
	_, _, err := (&Failover{}).Do(context.Background(), cands(a, b), Request{}, nil)
	if !errors.Is(err, err400) || b.Calls() != 0 {
		t.Fatalf("err %v", err)
	}
}

func TestAllFailAndOpenCircuits(t *testing.T) {
	f := &Failover{NewBreaker: func() *Breaker { return &Breaker{Threshold: 1, Cooldown: time.Hour, Now: time.Now} }}
	a := &fakeProvider{errs: []error{err503}}
	_, out, err := f.Do(context.Background(), cands(a), Request{}, nil)
	if !errors.Is(err, ErrAllFailed) || out.Failovers != 1 {
		t.Fatalf("err %v", err)
	}
	_, _, err = f.Do(context.Background(), cands(a), Request{}, nil)
	if !errors.Is(err, ErrAllFailed) || a.Calls() != 1 {
		t.Fatalf("open circuit must skip provider: err %v calls %d", err, a.Calls())
	}
	if _, _, err := f.Do(context.Background(), nil, Request{}, nil); !errors.Is(err, ErrNoCandidate) {
		t.Fatal(err)
	}
}

type haltAfter struct{ n, seen int }

func (h *haltAfter) Halted(context.Context) error {
	h.seen++
	if h.seen > h.n {
		return errors.New("run halted by operator")
	}
	return nil
}

func TestHaltHook(t *testing.T) {
	p := &fakeProvider{reply: "a b c d"}
	f := &Failover{Halt: &haltAfter{n: 2}} // before call + first chunk pass, second chunk halts
	var got string
	_, _, err := f.Do(context.Background(), cands(p), Request{}, func(c Chunk) error { got += c.Delta; return nil })
	if !errors.Is(err, ErrHalted) || got != "a " {
		t.Fatalf("err %v got %q", err, got)
	}
	f = &Failover{Halt: &haltAfter{n: 0}}
	if _, _, err := f.Do(context.Background(), cands(p), Request{}, nil); !errors.Is(err, ErrHalted) {
		t.Fatalf("pre-call halt: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q := &fakeProvider{errs: []error{context.Canceled}}
	if _, _, err := (&Failover{}).Do(ctx, cands(q, p), Request{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}
