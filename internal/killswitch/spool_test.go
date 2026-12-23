package killswitch

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

// ledger is a shared audit store with RecordOnce semantics (as audit.Recorder). With
// commitThenFail set, Record stores the event and still reports an error, like an append that
// committed after its caller's timeout.
type ledger struct {
	mu             sync.Mutex
	down           atomic.Bool
	commitThenFail atomic.Bool
	events         []audit.Event
	principals     []tenancy.Principal
}

func (l *ledger) Record(ctx context.Context, ev audit.Event) error {
	if l.down.Load() {
		return errors.New("ledger down")
	}
	p, _ := tenancy.From(ctx)
	l.mu.Lock()
	l.events = append(l.events, ev)
	l.principals = append(l.principals, p)
	l.mu.Unlock()
	if l.commitThenFail.Load() {
		return context.DeadlineExceeded
	}
	return nil
}

func (l *ledger) RecordOnce(ctx context.Context, ev audit.Event) error {
	if l.down.Load() {
		return errors.New("ledger down")
	}
	l.mu.Lock()
	for _, e := range l.events {
		if e.Type == ev.Type && e.Payload[audit.EventIDKey] == ev.Payload[audit.EventIDKey] {
			l.mu.Unlock()
			return nil
		}
	}
	l.mu.Unlock()
	l.commitThenFail.Store(false)
	return l.Record(ctx, ev)
}

func (l *ledger) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}

var spoolKey = make([]byte, 32)

func spoolController(t *testing.T, srv *server.Server, au Auditor, key []byte) *Controller {
	t.Helper()
	_, priv := testnats.Key(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := NewController(context.Background(), testnats.Conn(t, srv), Config{
		ID: "ctl", KeyID: "halt-1", Key: signing.Ed25519Private(priv), Authz: az, Audit: au, SpoolKey: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ctl.Close)
	return ctl
}

// Gap 4 of docs/design/horizontal-scale.md: a halt issued while the ledger is down is recorded
// once the ledger recovers, even though the controller that issued it is gone; another
// controller drains it. Before the durable spool the record was lost with the process.
func TestHaltAuditSurvivesRestart(t *testing.T) {
	srv := testnats.Server(t)
	led := &ledger{}
	led.down.Store(true)
	a := spoolController(t, srv, led, spoolKey)
	rc, err := a.HaltRun(op("alice", "prod", "pwd", "operator"), runA, "ledger down")
	if err != nil || !rc.AuditPending {
		t.Fatalf("halt during ledger outage: %v %+v", err, rc)
	}
	if a.spool.pending() != 0 {
		t.Fatal("the event should be in the durable spool, not in memory")
	}
	a.Close()
	a.nc.Close() // the pod is gone
	led.down.Store(false)
	spoolController(t, srv, led, spoolKey)
	// If controller A had been handed the message when it went, JetStream redelivers it only
	// after the ack wait, so that is the bound, not the usual second.
	waitFor(t, "spooled halt recorded by another controller", spoolAckWait+10*time.Second, func() bool { return led.count() == 1 })
	time.Sleep(300 * time.Millisecond)
	led.mu.Lock()
	defer led.mu.Unlock()
	ev, p := led.events[0], led.principals[0]
	if len(led.events) != 1 || ev.Type != "killswitch.halt" || ev.Payload["run_id"] != runA ||
		ev.Payload["reason"] != "ledger down" || ev.Payload["issued_at"] == "" || !uuidOK(ev.Payload[audit.EventIDKey].(string)) {
		t.Fatalf("recorded %+v", led.events)
	}
	if p.TenantID != tenantA || p.EnvironmentID != envA || p.Subject != "alice" {
		t.Fatalf("recorded for the wrong principal: %+v", p)
	}
}

// An append that committed but timed out is not duplicated by the spool, and a message in the
// spool that was not sealed with the KEK is dropped, never written to the ledger.
func TestHaltAuditRecordOnce(t *testing.T) {
	srv := testnats.Server(t)
	led := &ledger{}
	led.commitThenFail.Store(true)
	ctl := spoolController(t, srv, led, spoolKey)
	rc, err := ctl.HaltRun(op("alice", "prod", "pwd", "operator"), runB, "slow ledger")
	if err != nil || !rc.AuditPending {
		t.Fatalf("halt: %v %+v", err, rc)
	}
	js, err := jetstream.New(ctl.nc)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "spool drained", 5*time.Second, func() bool {
		info, err := js.Stream(context.Background(), StreamSpool)
		return err == nil && info.CachedInfo().State.Msgs == 0
	})
	if led.count() != 1 {
		t.Fatalf("committed append duplicated: %d records", led.count())
	}

	// Forged: right subject and message id, sealed with another key.
	other, err := newDurable(context.Background(), ctl.nc, make32(9), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.publish(op("mallory", "prod", "pwd", "operator"), audit.Event{
		Type: "killswitch.halt", Payload: map[string]any{audit.EventIDKey: newEventID(), "scope": "global"},
	}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "forged message dropped", 5*time.Second, func() bool { return ctl.spool.dropped.Load() == 1 })
	if led.count() != 1 {
		t.Fatalf("forged spool message reached the ledger: %d records", led.count())
	}
	if _, err := newDurable(context.Background(), ctl.nc, []byte("short"), 1); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("short spool key accepted: %v", err)
	}
}

// Without a spool key the spool stays in memory (as before), and every event still carries an
// event id and the halt's own time.
func TestHaltAuditMemoryOnly(t *testing.T) {
	srv := testnats.Server(t)
	led := &ledger{}
	led.down.Store(true)
	ctl := spoolController(t, srv, led, nil)
	if _, err := ctl.HaltGlobal(op("ops1", "prod", "mfa", "platform_operator"), "x"); err != nil {
		t.Fatal(err)
	}
	if ctl.spool.pending() != 1 {
		t.Fatal("memory-only spool did not hold the event")
	}
	led.down.Store(false)
	waitFor(t, "memory spool flushed", 3*time.Second, func() bool { return ctl.spool.pending() == 0 && led.count() == 1 })
	if !uuidOK(led.events[0].Payload[audit.EventIDKey].(string)) {
		t.Fatalf("no event id: %+v", led.events[0])
	}
}

func make32(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

// When JetStream refuses the event too, it waits in memory and is retried into the ledger or
// the durable store; an auditor without RecordOnce is drained with Record.
func TestHaltAuditDurableRefusedFallsBackToMemory(t *testing.T) {
	srv := testnats.Server(t)
	au := &fakeAudit{}
	au.fail.Store(true)
	ctl := spoolController(t, srv, au, spoolKey)
	js, err := jetstream.New(ctl.nc)
	if err != nil {
		t.Fatal(err)
	}
	if err := js.DeleteStream(context.Background(), StreamSpool); err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.HaltRun(op("alice", "prod", "pwd", "operator"), runA, "both down"); err != nil {
		t.Fatal(err)
	}
	if ctl.spool.pending() != 1 {
		t.Fatal("event lost when the durable store refused it")
	}
	time.Sleep(1200 * time.Millisecond) // a flush with both still down keeps it
	if ctl.spool.pending() != 1 || len(au.types()) != 0 {
		t.Fatal("event dropped while the ledger and the stream were down")
	}
	au.fail.Store(false)
	waitFor(t, "memory spool flushed to the ledger", 3*time.Second, func() bool {
		return ctl.spool.pending() == 0 && len(au.types()) == 1
	})
	if _, err := newDurable(context.Background(), ctl.nc, spoolKey, 1); err != nil {
		t.Fatal(err)
	}
	if err := ctl.spool.recordOnce(op("alice", "prod", "pwd", "operator"), audit.Event{Type: "killswitch.halt"}); err != nil {
		t.Fatalf("Record fallback: %v", err)
	}
}

func TestSpoolSubject(t *testing.T) {
	p := tenancy.Principal{TenantID: tenantA, EnvironmentID: envA}
	if got := spoolSubject(p, audit.Event{}); got != SubjectSpool+tenantA+"."+envA {
		t.Fatal(got)
	}
	if got := spoolSubject(p, audit.Event{TenantLevel: true}); got != SubjectSpool+tenantA+"._" {
		t.Fatal(got)
	}
}
