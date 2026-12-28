package hitl_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

var digest = strings.Repeat("d", 64)

type env struct {
	db        *testpg.DB
	st        *hitl.Store
	tid       string
	envs      map[string]string
	clock     time.Time
	requester context.Context
}

func (e *env) as(envName, kind, subject, acr string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: subject,
		TenantID: e.tid, EnvironmentID: e.envs[envName], EnvKind: kind, Roles: roles, ACR: acr,
	})
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{db: db, tid: tid, envs: envs, clock: time.Now()}
	e.st = &hitl.Store{DB: db.App, Authz: az, TTL: time.Hour, Now: func() time.Time { return e.clock }}
	e.requester = e.as("dev", "dev", "alice", "pwd", "operator")
	return e
}

func TestApproveAndConsumeOnce(t *testing.T) {
	e := newEnv(t)
	id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Consume(e.requester, id, "demo-ops/restart_service", digest, "alice", ""); !errors.Is(err, hitl.ErrNotApproved) {
		t.Fatalf("pending consumed: %v", err)
	}
	pend, err := e.st.Pending(e.requester)
	if err != nil || len(pend) != 1 || pend[0].ID != id {
		t.Fatalf("pending: %v %v", pend, err)
	}
	// Self-approval is refused by policy even for a reviewer.
	self := e.as("dev", "dev", "alice", "mfa", "hitl_reviewer")
	if _, err := e.st.Decide(self, id, true, ""); !errors.Is(err, hitl.ErrForbidden) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err := e.st.Decide(e.as("dev", "dev", "carol", "mfa", "developer"), id, true, ""); !errors.Is(err, hitl.ErrForbidden) {
		t.Fatalf("non-reviewer: %v", err)
	}
	if _, err := e.st.Decide(context.Background(), id, true, ""); !errors.Is(err, hitl.ErrForbidden) {
		t.Fatalf("no principal: %v", err)
	}
	bob := e.as("dev", "dev", "bob", "pwd", "hitl_reviewer")
	a, err := e.st.Decide(bob, id, true, "change ticket 42")
	if err != nil || a.Status != "approved" || a.DecidedBy != "bob" || a.DecidedACR != "pwd" {
		t.Fatalf("decide: %+v %v", a, err)
	}
	if _, err := e.st.Decide(bob, id, false, ""); !errors.Is(err, hitl.ErrDecided) {
		t.Fatalf("redecide: %v", err)
	}
	// Bound to tool, arguments and requester.
	for _, c := range [][3]string{
		{"demo-ops/other", digest, "alice"},
		{"demo-ops/restart_service", strings.Repeat("e", 64), "alice"},
		{"demo-ops/restart_service", digest, "mallory"},
	} {
		if err := e.st.Consume(e.requester, id, c[0], c[1], c[2], ""); !errors.Is(err, hitl.ErrNotApproved) {
			t.Fatalf("mismatch %v: %v", c, err)
		}
	}
	if err := e.st.Consume(e.requester, id, "demo-ops/restart_service", digest, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Consume(e.requester, id, "demo-ops/restart_service", digest, "alice", ""); !errors.Is(err, hitl.ErrNotApproved) {
		t.Fatalf("replay: %v", err)
	}
	if err := e.st.Consume(e.requester, "not-a-uuid", "x", digest, "alice", ""); !errors.Is(err, hitl.ErrNotApproved) {
		t.Fatalf("bad id: %v", err)
	}
	got, err := e.st.Get(e.requester, id)
	if err != nil || got.Status != "consumed" {
		t.Fatalf("get: %+v %v", got, err)
	}
	if _, _, err := audit.VerifyDB(context.Background(), e.db.Admin, e.tid, nil); err != nil {
		t.Fatal(err)
	}
	var types string
	_ = e.db.Admin.QueryRow(context.Background(), `SELECT string_agg(event_type, ',' ORDER BY seq)
		FROM surya.audit_records`).Scan(&types)
	if types != "hitl.requested,hitl.decision,hitl.consumed" {
		t.Fatalf("audit trail %q", types)
	}
}

func TestProdNeedsMFAAndEnvIsolation(t *testing.T) {
	e := newEnv(t)
	req := e.as("prod", "prod", "alice", "mfa", "operator")
	id, err := e.st.Request(req, "demo-ops", "demo-ops/restart_service", digest, "alice", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Decide(e.as("prod", "prod", "bob", "pwd", "hitl_reviewer"), id, true, ""); !errors.Is(err, hitl.ErrForbidden) {
		t.Fatalf("prod without mfa: %v", err)
	}
	// The dev environment cannot see or decide prod approvals.
	dev := e.as("dev", "dev", "bob", "mfa", "hitl_reviewer")
	if _, err := e.st.Get(dev, id); !errors.Is(err, hitl.ErrNotFound) {
		t.Fatalf("cross env get: %v", err)
	}
	if _, err := e.st.Decide(dev, id, true, ""); !errors.Is(err, hitl.ErrNotFound) {
		t.Fatalf("cross env decide: %v", err)
	}
	a, err := e.st.Decide(e.as("prod", "prod", "bob", "mfa", "hitl_reviewer"), id, false, "not now")
	if err != nil || a.Status != "rejected" {
		t.Fatalf("reject: %+v %v", a, err)
	}
	if err := e.st.Consume(req, id, "demo-ops/restart_service", digest, "alice", ""); !errors.Is(err, hitl.ErrNotApproved) {
		t.Fatalf("rejected consumed: %v", err)
	}
}

func TestExpiry(t *testing.T) {
	e := newEnv(t)
	id, _ := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "", nil)
	// A second, different call (a repeat of the same call would reuse the open approval).
	id2, _ := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "", []byte(`{"n":2}`))
	bob := e.as("dev", "dev", "bob", "pwd", "hitl_reviewer")
	if _, err := e.st.Decide(bob, id2, true, ""); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(2 * time.Hour)
	if p, _ := e.st.Pending(e.requester); len(p) != 0 {
		t.Fatalf("expired still pending: %v", p)
	}
	if _, err := e.st.Decide(bob, id, true, ""); !errors.Is(err, hitl.ErrExpired) {
		t.Fatalf("decide expired: %v", err)
	}
	if a, _ := e.st.Get(e.requester, id); a.Status != "expired" {
		t.Fatalf("status %q", a.Status)
	}
	if err := e.st.Consume(e.requester, id2, "demo-ops/restart_service", digest, "alice", ""); !errors.Is(err, hitl.ErrNotApproved) {
		t.Fatalf("approved but expired consumed: %v", err)
	}
	if _, err := (&hitl.Store{DB: e.db.App}).Request(context.Background(), "s", "t", digest, "a", "", nil); err == nil {
		t.Fatal("no principal must fail")
	}
}
