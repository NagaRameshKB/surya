package console_test

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/NagaRameshKB/surya/internal/console"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testnats"
)

var slotKey = make([]byte, 32)

func slots(t *testing.T, srv *server.Server, ttl time.Duration) *console.NATSSlots {
	t.Helper()
	s, err := console.NewNATSSlots(context.Background(), testnats.Conn(t, srv), slotKey, 1, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func principal(subject, env string) tenancy.Principal {
	return tenancy.Principal{Issuer: "https://idp", Subject: subject, TenantID: "11111111-1111-4111-8111-111111111111", EnvironmentID: env}
}

const envDev = "22222222-2222-4222-8222-222222222222"

// Gap 2 of docs/design/horizontal-scale.md: the per-user limit holds across replicas. Before
// the fix each replica counted its own streams, so 3 replicas gave a user 12.
func TestStreamLimitAcrossReplicas(t *testing.T) {
	srv := testnats.Server(t)
	a, b := slots(t, srv, 0), slots(t, srv, 0)
	ctx := context.Background()
	alice := principal("alice", envDev)
	var held []console.SlotLease
	for range 4 {
		l, err := a.Acquire(ctx, alice, 4)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, l)
	}
	if _, err := b.Acquire(ctx, alice, 4); !errors.Is(err, console.ErrBusy) {
		t.Fatalf("5th stream on another replica: %v", err)
	}
	if l, err := b.Acquire(ctx, principal("bob", envDev), 4); err != nil {
		t.Fatalf("another user is not limited by alice: %v", err)
	} else {
		l.Release()
	}
	held[0].Release()
	held[0].Release() // idempotent
	l, err := b.Acquire(ctx, alice, 4)
	if err != nil {
		t.Fatalf("released slot not reusable on another replica: %v", err)
	}
	l.Release()
	for _, l := range held[1:] {
		l.Release()
	}
}

// A replica that dies holding slots frees them within the TTL; a slot taken over (here,
// deleted) is lost by its holder at the next renewal, which ends the stream.
func TestStreamSlotExpiryAndLoss(t *testing.T) {
	srv := testnats.Server(t)
	ttl := 600 * time.Millisecond
	nc := testnats.Conn(t, srv)
	dying, err := console.NewNATSSlots(context.Background(), nc, slotKey, 1, ttl)
	if err != nil {
		t.Fatal(err)
	}
	alice := principal("alice", envDev)
	if _, err := dying.Acquire(context.Background(), alice, 1); err != nil {
		t.Fatal(err)
	}
	nc.Close() // the replica is gone: no renewals, no release
	other := slots(t, srv, ttl)
	if _, err := other.Acquire(context.Background(), alice, 1); !errors.Is(err, console.ErrBusy) {
		t.Fatalf("slot free before its TTL: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	var l console.SlotLease
	for l == nil {
		if l, err = other.Acquire(context.Background(), alice, 1); err != nil && time.Now().After(deadline) {
			t.Fatalf("dead replica's slot never expired: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case <-l.Lost():
		t.Fatal("a renewed slot was lost")
	case <-time.After(2 * ttl):
	}
	js, err := jetstream.New(testnats.Conn(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(context.Background(), console.BucketStreams)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kv.Keys(context.Background())
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %v %v", keys, err)
	}
	if strings.Contains(keys[0], "alice") || !strings.HasPrefix(keys[0], alice.TenantID+"."+envDev+".") {
		t.Fatalf("slot key must carry tenant and environment, never the user id: %s", keys[0])
	}
	if err := kv.Delete(context.Background(), keys[0]); err != nil {
		t.Fatal(err)
	}
	select {
	case <-l.Lost():
	case <-time.After(2 * ttl):
		t.Fatal("a slot taken away was not reported lost")
	}
	l.Release()
	if _, err := console.NewNATSSlots(context.Background(), nc, []byte("short"), 1, 0); err == nil {
		t.Fatal("short key accepted")
	}
}

// End to end: two console replicas on one NATS, MaxStreams 1. A stream open on replica A
// makes replica B refuse the same user (429); with NATS gone, a new stream is refused (503),
// never let through uncounted.
func TestConsoleStreamLimitAcrossReplicas(t *testing.T) {
	e := newEnv(t)
	e.run(t, e.tid, e.envs["dev"], "live", false)
	srv := testnats.Server(t)
	who := as(e.as(e.tid, e.envs["dev"], "vic", "viewer"))
	serve := func(s console.Slots) string {
		svc := &console.Service{DB: e.svc.DB, Authz: e.svc.Authz, Poll: e.svc.Poll, MaxStreams: e.svc.MaxStreams, Slots: s}
		mux := http.NewServeMux()
		svc.Routes(mux, who)
		h := httptest.NewServer(mux)
		t.Cleanup(h.Close)
		return h.URL
	}
	a, b := serve(slots(t, srv, 0)), serve(slots(t, srv, 0))
	resp, err := http.Get(a + "/v1/runs/live/events")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("first stream %v %v", resp, err)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Scan() // the stream is open (slot held)
	if r2, err := http.Get(b + "/v1/runs/live/events"); err != nil || r2.StatusCode != 429 {
		t.Fatalf("second stream on another replica: %v %v", r2, err)
	}
	// The test's authn replaces the request context, so a closed client is not noticed: end
	// the stream by finishing the run, as a real run would.
	if _, err := e.db.Admin.Exec(context.Background(), `UPDATE surya.agent_runs SET state = 'TASK_STATE_COMPLETED',
		finished_at = now(), updated_at = now() WHERE id = 'live'`); err != nil {
		t.Fatal(err)
	}
	for sc.Scan() { // until "end": the slot is released
	}
	resp.Body.Close()
	if r4, err := http.Get(b + "/v1/runs/live/events"); err != nil || r4.StatusCode != 200 {
		t.Fatalf("slot not released after the stream ended: %v %v", r4, err)
	} else {
		r4.Body.Close()
	}

	nc := testnats.Conn(t, srv)
	down, err := console.NewNATSSlots(context.Background(), nc, slotKey, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := serve(down)
	nc.Close()
	if r3, err := http.Get(c + "/v1/runs/live/events"); err != nil || r3.StatusCode != 503 {
		t.Fatalf("stream with NATS gone: %v %v", r3, err)
	}
}

// On shutdown (Done closed) live streams end, so the client reconnects to another replica
// instead of being cut at the hard shutdown deadline.
func TestStreamsEndOnShutdown(t *testing.T) {
	e := newEnv(t)
	e.run(t, e.tid, e.envs["dev"], "live", false)
	done := make(chan struct{})
	svc := &console.Service{DB: e.svc.DB, Authz: e.svc.Authz, Poll: 10 * time.Millisecond, MaxStream: time.Minute, Done: done}
	mux := http.NewServeMux()
	svc.Routes(mux, as(e.as(e.tid, e.envs["dev"], "vic", "viewer")))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/v1/runs/live/events")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("stream %v %v", resp, err)
	}
	defer resp.Body.Close()
	ended := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
		}
		close(ended)
	}()
	close(done)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("stream kept running after shutdown began")
	}
}
