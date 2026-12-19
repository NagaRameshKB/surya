//go:build chaos

package chaos

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/testoidc"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func ok(r reply) bool { return r.status == 200 && strings.Contains(r.body, `"result"`) }

func TestNATSOutageHaltsToolCalls(t *testing.T) {
	tg := start(t)
	op := tg.tok("alice", "operator")
	if r := tg.call(op, "read_metrics"); !ok(r) || tg.up.calls.Load() != 1 {
		t.Fatalf("baseline %d %s", r.status, r.body)
	}
	tg.rig.Srv.Shutdown()
	waitFor(t, "tool calls refused after NATS loss", func() bool { return !ok(tg.call(op, "read_metrics")) })
	before := tg.up.calls.Load()
	for range 20 {
		if r := tg.call(op, "read_metrics"); ok(r) {
			t.Fatalf("tool call succeeded with the halt plane down: %s", r.body)
		}
	}
	if n := tg.up.calls.Load(); n != before {
		t.Fatalf("upstream reached %d times with the halt plane down", n-before)
	}
	// A halt cannot be confirmed without the plane: it must not report success.
	if r := tg.send("POST", "/v1/halts/runs/7f3c2a10-0000-4000-8000-000000000001", op, `{"reason":"chaos"}`, nil); r.status < 500 {
		t.Fatalf("halt reported %d without NATS: %s", r.status, r.body)
	}
	// A console live stream needs its cross-replica slot in NATS: refused, never uncounted.
	if _, err := tg.db.Admin.Exec(context.Background(), `INSERT INTO surya.agent_runs (tenant_id, environment_id,
		id, agent, requested_by, state, plan) VALUES ($1, $2, 'chaos-live', 'triage', 'alice', 'TASK_STATE_WORKING', '[]')`,
		tg.tid, tg.env); err != nil {
		t.Fatal(err)
	}
	if r := tg.send("GET", "/v1/runs/chaos-live/events", tg.tok("vic", "viewer"), "", nil); r.status != 503 {
		t.Fatalf("live stream without NATS: %d %s", r.status, r.body)
	}
}

func TestPostgresOutageNoActionWithoutAudit(t *testing.T) {
	tg := start(t)
	op := tg.tok("alice", "operator")
	if r := tg.call(op, "read_metrics"); !ok(r) {
		t.Fatalf("baseline %d %s", r.status, r.body)
	}
	tg.pg.cut()
	before := tg.up.calls.Load()
	for range 10 {
		if r := tg.call(op, "read_metrics"); ok(r) {
			t.Fatalf("tool call succeeded with the database down: %s", r.body)
		}
	}
	if n := tg.up.calls.Load(); n != before {
		t.Fatalf("upstream reached %d times without an audit record", n-before)
	}
	viewer := tg.tok("vic", "viewer", "hitl_reviewer")
	for _, p := range []string{"/v1/runs", "/v1/metrics/summary", "/v1/approvals", "/v1/environments"} {
		if r := tg.send("GET", p, viewer, "", nil); r.status != 503 && r.status != 403 {
			t.Errorf("%s with the database down: %d %s", p, r.status, r.body)
		}
	}
	tg.pg.restore()
	waitFor(t, "recovery after the database returns", func() bool { return ok(tg.call(op, "read_metrics")) })
	// Every call that reached the upstream has its audit record, and the chain is intact.
	ctx := context.Background()
	var calls int64
	if err := tg.db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'tool.call'`).Scan(&calls); err != nil {
		t.Fatal(err)
	}
	if calls < tg.up.calls.Load() {
		t.Fatalf("%d upstream calls but %d tool.call audit records", tg.up.calls.Load(), calls)
	}
	if _, n, err := audit.VerifyDB(ctx, tg.db.Auditor, tg.tid, nil); err != nil || n == 0 {
		t.Fatalf("audit chain after outage: %d records, %v", n, err)
	}
}

func TestTemporalOutageRefusesNewWork(t *testing.T) {
	tg := start(t)
	tg.temporal.down.Store(true)
	msg := `{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"status?"}]}}`
	r := tg.send("POST", "/message:send", tg.tok("peer-a", "developer"), msg, map[string]string{"A2A-Version": "1.0"})
	if r.status != 503 {
		t.Fatalf("new run with Temporal down: %d %s", r.status, r.body)
	}
	var working int
	if err := tg.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.a2a_tasks
		WHERE state NOT IN ('TASK_STATE_FAILED')`).Scan(&working); err != nil || working != 0 {
		t.Fatalf("%d tasks left looking alive (%v)", working, err)
	}
	var leases int
	if err := tg.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.secret_leases`).Scan(&leases); err != nil || leases != 0 {
		t.Fatalf("%d orphan leases (%v)", leases, err)
	}
	// The kill switch does not depend on Temporal.
	if r := tg.send("POST", "/v1/halts/runs/7f3c2a10-0000-4000-8000-000000000001", tg.tok("alice", "operator"), `{"reason":"chaos"}`, nil); r.status >= 300 {
		t.Fatalf("halt with Temporal down: %d %s", r.status, r.body)
	}
}

func TestIdPOutageNoNewSessions(t *testing.T) {
	tg := start(t)
	viewer := tg.tok("vic", "viewer")
	if r := tg.send("GET", "/v1/runs", viewer, "", nil); r.status != 200 { // keys fetched while the IdP is up
		t.Fatalf("baseline %d", r.status)
	}
	tg.is.Close()
	// A gateway replica that starts while the IdP is down refuses to start.
	if _, err := authn.New(context.Background(), authn.Config{IssuerURL: tg.is.URL, Audience: aud}); err == nil {
		t.Fatal("authn started without its IdP")
	}
	// A token signed by any other key, claiming this issuer, is refused (no JWKS to trust).
	other := testoidc.New(t)
	forged := "Bearer " + other.Token(t, aud, map[string]any{
		"iss": tg.is.URL, "sub": "mallory",
		"surya_tenant": tg.tid, "surya_env": tg.env, "surya_env_kind": "dev", "surya_roles": []string{"platform_admin"},
	})
	if r := tg.send("GET", "/v1/runs", forged, "", nil); r.status != 401 {
		t.Fatalf("forged token with the IdP down: %d %s", r.status, r.body)
	}
	// Sessions verified against the cached keys keep working until they expire.
	if r := tg.send("GET", "/v1/runs", viewer, "", nil); r.status != 200 {
		t.Fatalf("existing session: %d %s", r.status, r.body)
	}
}
