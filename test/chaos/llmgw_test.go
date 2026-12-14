//go:build chaos

package chaos

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/llmgw"
)

// surya-gw: with PostgreSQL gone, no prompt reaches a model, because the llm.invoke audit
// record (and the budget reservation) must be written first; it recovers when it returns.
func TestLLMGatewayPostgresOutageNoCallWithoutAudit(t *testing.T) {
	tg := startGW(t)
	if r := tg.chat(); !answered(r) {
		t.Fatalf("baseline %d %s", r.status, r.body)
	}
	tg.pg.cut()
	before := tg.model.calls.Load()
	for range 10 {
		if r := tg.chat(); r.status == 200 {
			t.Fatalf("model answered with the database down: %s", r.body)
		}
	}
	if n := tg.model.calls.Load() - before; n != 0 {
		t.Fatalf("model reached %d times without an audit record", n)
	}
	tg.pg.restore()
	waitFor(t, "recovery after the database returns", func() bool { return answered(tg.chat()) })
	ctx := context.Background()
	var invokes int64
	if err := tg.db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'llm.invoke'`).Scan(&invokes); err != nil {
		t.Fatal(err)
	}
	if invokes < tg.model.calls.Load() {
		t.Fatalf("%d model calls but %d llm.invoke audit records", tg.model.calls.Load(), invokes)
	}
	if _, n, err := audit.VerifyDB(ctx, tg.db.Auditor, tg.tid, nil); err != nil || n == 0 {
		t.Fatalf("audit chain after outage: %d records, %v", n, err)
	}
}

// surya-gw: without the halt plane a halt cannot be ruled out, so model calls are refused.
func TestLLMGatewayNATSOutageRefusesCalls(t *testing.T) {
	tg := startGW(t)
	if r := tg.chat(); !answered(r) {
		t.Fatalf("baseline %d %s", r.status, r.body)
	}
	tg.rig.Srv.Shutdown()
	waitFor(t, "model calls refused after NATS loss", func() bool { return !answered(tg.chat()) })
	before := tg.model.calls.Load()
	for range 20 {
		if r := tg.chat(); r.status == 200 {
			t.Fatalf("model answered with the halt plane down: %s", r.body)
		}
	}
	if n := tg.model.calls.Load() - before; n != 0 {
		t.Fatalf("model reached %d times with the halt plane down", n)
	}
}

// surya-gw: a model provider outage (503 and connection resets) is reported as an error; the
// gateway never fabricates an answer and never leaks internals. A short outage recovers on the
// next call; a long one opens the circuit breaker, which then stops calling the provider and
// keeps refusing (it does not answer from nowhere) until its cooldown has passed.
func TestLLMProviderOutageFailsClosed(t *testing.T) {
	tg := startGW(t)
	if r := tg.chat(); !answered(r) {
		t.Fatalf("baseline %d %s", r.status, r.body)
	}
	down := func(n int) {
		t.Helper()
		for range n {
			if r := tg.chat(); r.status < 500 {
				t.Fatalf("provider down but the gateway reported %d: %s", r.status, r.body)
			}
		}
	}
	tg.model.down.Store(true)
	down(llmgw.NewBreaker().Threshold - 1)
	tg.model.down.Store(false)
	if r := tg.chat(); !answered(r) {
		t.Fatalf("no recovery after a short outage: %d %s", r.status, r.body)
	}
	tg.model.down.Store(true)
	down(llmgw.NewBreaker().Threshold)
	tripped := tg.model.attempts.Load()
	down(10)
	if n := tg.model.attempts.Load() - tripped; n != 0 {
		t.Fatalf("open breaker still sent %d requests to a provider that is down", n)
	}
	tg.model.down.Store(false)
	if r := tg.chat(); r.status < 500 || answered(r) {
		t.Fatalf("open breaker answered during its cooldown: %d %s", r.status, r.body)
	}
}
