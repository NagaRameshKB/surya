package secrets_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

type fakeBackend struct {
	mu        sync.Mutex
	issueErr  error
	revokeErr error
	issued    map[string]secrets.Grant
	revoked   []string
}

func (f *fakeBackend) Issue(_ context.Context, g secrets.Grant) (secrets.Credential, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.issueErr != nil {
		return secrets.Credential{}, f.issueErr
	}
	if f.issued == nil {
		f.issued = map[string]secrets.Grant{}
	}
	f.issued[g.LeaseID] = g
	return secrets.Credential{Kind: "bearer", Secret: "s-" + g.LeaseID}, nil
}

func (f *fakeBackend) Revoke(_ context.Context, g secrets.Grant) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, g.LeaseID)
	return f.revokeErr
}

type fixture struct {
	db           *testpg.DB
	broker       *secrets.Broker
	tenant       string
	envs         map[string]string
	testingBE    *fakeBackend
	prodBE       *fakeBackend
	testing, prd context.Context
}

func setup(t *testing.T) *fixture {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"testing": "testing", "prod": "prod"})
	f := &fixture{
		db: db, broker: secrets.NewBroker(db.App), tenant: tid, envs: envs,
		testingBE: &fakeBackend{}, prodBE: &fakeBackend{},
	}
	f.broker.Register(tid, envs["testing"], "vault", f.testingBE)
	f.broker.Register(tid, envs["prod"], "vault", f.prodBE)
	mk := func(env, kind string) context.Context {
		return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
			Issuer:  "https://idp",
			Subject: "svc", TenantID: tid, EnvironmentID: envs[env], EnvKind: kind,
		})
	}
	f.testing, f.prd = mk("testing", "testing"), mk("prod", "prod")
	return f
}

func req(ttl time.Duration) secrets.Request {
	return secrets.Request{Backend: "vault", TaskID: "task-1", Tool: "demo/read", Target: "orders", TTL: ttl}
}

func TestClampTTL(t *testing.T) {
	cases := map[time.Duration]time.Duration{
		0: 60 * time.Second, -time.Second: 60 * time.Second,
		time.Second: 60 * time.Second, 90 * time.Second: 90 * time.Second, time.Hour: 300 * time.Second,
	}
	for in, want := range cases {
		if got := secrets.ClampTTL(in); got != want {
			t.Errorf("ClampTTL(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestIssueScopesAndClampsAndAudits(t *testing.T) {
	f := setup(t)
	l, err := f.broker.Issue(f.testing, req(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := l.ExpiresAt.Sub(l.IssuedAt); got != secrets.MaxTTL {
		t.Errorf("TTL not clamped: %v", got)
	}
	if _, ok := f.testingBE.issued[l.ID]; !ok || len(f.prodBE.issued) != 0 {
		t.Fatal("lease must come from the testing backend only")
	}
	var stored int
	_ = f.db.Admin.QueryRow(context.Background(),
		`SELECT count(*) FROM surya.secret_leases WHERE lease_digest LIKE 's-%'`).Scan(&stored)
	if stored != 0 {
		t.Fatal("credential stored in plaintext")
	}
	types := map[string]int{}
	_ = audit.ReadChain(context.Background(), f.db.Auditor, f.tenant, func(r audit.Record) error {
		types[r.EventType]++
		return nil
	})
	if types["secret.lease.requested"] != 1 || types["secret.lease.issued"] != 1 {
		t.Errorf("audit events: %v", types)
	}
}

func TestTestingCannotReachProd(t *testing.T) {
	f := setup(t)
	r := req(0)
	r.EnvironmentID = f.envs["prod"]
	if _, err := f.broker.Issue(f.testing, r); !errors.Is(err, secrets.ErrScope) {
		t.Errorf("explicit prod env from testing principal: %v", err)
	}
	r = req(0)
	r.Backend = "prod-only"
	f.broker.Register(f.tenant, f.envs["prod"], "prod-only", f.prodBE)
	if _, err := f.broker.Issue(f.testing, r); !errors.Is(err, secrets.ErrNoBackend) {
		t.Errorf("prod backend reached from testing: %v", err)
	}
	if len(f.prodBE.issued) != 0 {
		t.Fatal("prod backend minted a credential for a testing principal")
	}
}

func TestIssueRejects(t *testing.T) {
	f := setup(t)
	if _, err := f.broker.Issue(context.Background(), req(0)); !errors.Is(err, tenancy.ErrNoPrincipal) {
		t.Errorf("no principal: %v", err)
	}
	bad := req(0)
	bad.TaskID = ""
	if _, err := f.broker.Issue(f.testing, bad); !errors.Is(err, secrets.ErrBadRequest) {
		t.Errorf("missing task: %v", err)
	}
	f.testingBE.issueErr = errors.New("boom")
	if _, err := f.broker.Issue(f.testing, req(0)); !errors.Is(err, secrets.ErrBackend) {
		t.Errorf("backend failure: %v", err)
	}
}

func TestRecordFailureRevokesCredential(t *testing.T) {
	f := setup(t)
	if _, err := f.db.Admin.Exec(context.Background(),
		`REVOKE INSERT ON surya.secret_leases FROM surya_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.broker.Issue(f.testing, req(0)); err == nil {
		t.Fatal("issue must fail when the lease cannot be recorded")
	}
	if len(f.testingBE.revoked) != 1 {
		t.Fatalf("minted credential was not revoked: %v", f.testingBE.revoked)
	}
}

func TestRevokePaths(t *testing.T) {
	f := setup(t)
	l1, _ := f.broker.Issue(f.testing, req(0))
	l2, _ := f.broker.Issue(f.testing, req(0))
	if err := f.broker.Revoke(f.testing, l1.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.broker.Revoke(f.testing, l1.ID); !errors.Is(err, secrets.ErrNotFound) {
		t.Errorf("double revoke: %v", err)
	}
	if err := f.broker.Revoke(f.prd, l2.ID); !errors.Is(err, secrets.ErrNotFound) {
		t.Errorf("prod principal revoked a testing lease (RLS leak): %v", err)
	}
	if n, err := f.broker.RevokeTask(f.testing, "task-1"); err != nil || n != 1 {
		t.Errorf("RevokeTask: %d %v", n, err)
	}
	l3, _ := f.broker.Issue(f.testing, req(0))
	f.broker.SetClock(func() time.Time { return time.Now().Add(10 * time.Minute) })
	f.testingBE.revokeErr = errors.New("backend down")
	n, err := f.broker.RevokeExpired(f.testing)
	if n != 1 || !errors.Is(err, secrets.ErrBackend) {
		t.Errorf("reaper must surface backend failures: %d %v", n, err)
	}
	if len(f.testingBE.revoked) != 3 || f.testingBE.revoked[2] != l3.ID {
		t.Errorf("revoked: %v", f.testingBE.revoked)
	}
	if _, err := f.broker.RevokeTask(context.Background(), "x"); !errors.Is(err, tenancy.ErrNoPrincipal) {
		t.Errorf("no principal: %v", err)
	}
}

// A revocation whose backend call failed stays revoked but unconfirmed, and a later sweep
// retries it (audited) until the backend confirms it; a confirmed lease is never retried.
func TestFailedBackendRevocationIsRetried(t *testing.T) {
	f := setup(t)
	now := time.Now()
	f.broker.SetClock(func() time.Time { return now })
	l, err := f.broker.Issue(f.testing, req(0))
	if err != nil {
		t.Fatal(err)
	}
	f.testingBE.revokeErr = errors.New("backend down")
	if err := f.broker.Revoke(f.testing, l.ID); !errors.Is(err, secrets.ErrBackend) {
		t.Fatalf("backend failure hidden: %v", err)
	}
	f.testingBE.revokeErr = nil
	// Within the grace period the in-flight revocation is not raced.
	if _, err := f.broker.RevokeExpired(f.testing); err != nil || len(f.testingBE.revoked) != 1 {
		t.Fatalf("retried within grace: %v %v", f.testingBE.revoked, err)
	}
	now = now.Add(secrets.RetryGrace)
	if _, err := f.broker.RevokeExpired(f.testing); err != nil {
		t.Fatal(err)
	}
	if len(f.testingBE.revoked) != 2 || f.testingBE.revoked[1] != l.ID {
		t.Fatalf("failed revocation not retried: %v", f.testingBE.revoked)
	}
	now = now.Add(time.Hour)
	if _, err := f.broker.RevokeTask(f.testing, "none"); err != nil || len(f.testingBE.revoked) != 2 {
		t.Fatalf("confirmed revocation retried again: %v %v", f.testingBE.revoked, err)
	}
	var retried int
	if err := f.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
		WHERE event_type = 'secret.lease.revoke_retried'`).Scan(&retried); err != nil || retried != 1 {
		t.Fatalf("retry audited %d times: %v", retried, err)
	}
}
