package llmgw

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestClientErrorsNeverOpenCircuit: requests the provider rejects (4xx) are the caller's
// fault. Breakers are shared by every tenant, so if they counted, one tenant could shut a
// model off for all tenants for free.
func TestClientErrorsNeverOpenCircuit(t *testing.T) {
	f := &Failover{}
	bad := &fakeProvider{errs: []error{err400, err400, err400, err400, err400, err400, err400, err400, err400, err400}}
	for range 10 {
		_, _, _ = f.Do(context.Background(), []Candidate{{Name: "m", Provider: bad}}, Request{}, nil)
	}
	victim := &fakeProvider{reply: "ok"}
	resp, _, err := f.Do(context.Background(), []Candidate{{Name: "m", Provider: victim}}, Request{}, nil)
	if err != nil || resp.Content != "ok" || f.breaker("m").State() != Closed {
		t.Fatalf("4xx responses opened the shared circuit: err %v state %v", err, f.breaker("m").State())
	}
}

// halfOpen returns a Failover whose breaker for "m" is half-open with the probe slot free.
func halfOpen(now *time.Time) *Failover {
	f := &Failover{NewBreaker: func() *Breaker {
		return &Breaker{Threshold: 1, Cooldown: time.Minute, Now: func() time.Time { return *now }}
	}}
	f.breaker("m").Failure()
	*now = now.Add(time.Minute)
	return f
}

// TestUnsettledProbeFreesHalfOpen: a probe that ends with a halt, a cancelled caller, a
// disconnected stream client or a client error must not leave the circuit shut for good.
func TestUnsettledProbeFreesHalfOpen(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := map[string]func(f *Failover) error{
		"cancelled": func(f *Failover) error {
			_, _, err := f.Do(cancelled, []Candidate{{Name: "m", Provider: &fakeProvider{errs: []error{context.Canceled}}}}, Request{}, nil)
			return err
		},
		"halted": func(f *Failover) error {
			f.Halt = &haltAfter{n: 1}
			_, _, err := f.Do(context.Background(), []Candidate{{Name: "m", Provider: &fakeProvider{reply: "a b"}}}, Request{},
				func(Chunk) error { return nil })
			f.Halt = nil
			return err
		},
		"client gone": func(f *Failover) error {
			_, _, err := f.Do(context.Background(), []Candidate{{Name: "m", Provider: &fakeProvider{reply: "a b"}}}, Request{},
				func(Chunk) error { return errors.New("client disconnected") })
			return err
		},
		"client error": func(f *Failover) error {
			_, _, err := f.Do(context.Background(), []Candidate{{Name: "m", Provider: &fakeProvider{errs: []error{err400}}}}, Request{}, nil)
			return err
		},
	}
	for name, probe := range cases {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(0, 0)
			f := halfOpen(&now)
			if err := probe(f); err == nil {
				t.Fatal("probe should have failed")
			}
			ok := &fakeProvider{reply: "ok"}
			if _, _, err := f.Do(context.Background(), []Candidate{{Name: "m", Provider: ok}}, Request{}, nil); err != nil {
				t.Fatalf("circuit stuck after an unsettled probe: %v", err)
			}
			if f.breaker("m").State() != Closed {
				t.Fatal("healthy call must close the circuit")
			}
		})
	}
}

// TestStaleProbeExpires: a probe never settled (e.g. a goroutine that never returns) frees
// the half-open slot after one cooldown.
func TestStaleProbeExpires(t *testing.T) {
	now := time.Unix(0, 0)
	b := &Breaker{Threshold: 1, Cooldown: time.Minute, Now: func() time.Time { return now }}
	b.Failure()
	now = now.Add(time.Minute)
	if !b.Allow() || b.Allow() {
		t.Fatal("exactly one probe in half-open")
	}
	now = now.Add(time.Minute)
	if !b.Allow() {
		t.Fatal("a probe unsettled for a cooldown must free the slot")
	}
}
