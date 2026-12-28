package secrets_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// expire moves a lease's validity window into the past (the CHECK keeps 60-300 s), so the
// database's clock, which surya.due_lease_scopes uses, sees it as due.
func expire(t *testing.T, f *fixture, leaseID string) {
	t.Helper()
	if _, err := f.db.Admin.Exec(context.Background(), `UPDATE surya.secret_leases
		SET issued_at = now() - interval '10 minutes', expires_at = now() - interval '9 minutes' WHERE id = $1`, leaseID); err != nil {
		t.Fatal(err)
	}
}

// TestSweepRevokesAcrossTenants: the reaper finds due leases in every tenant and environment
// without bypassing RLS, revokes only those (audited as the lease reaper), and two reapers
// running at once revoke each lease at its backend once.
func TestSweepRevokesAcrossTenants(t *testing.T) {
	f := setup(t)
	gid, genvs := f.db.Seed(t, "globex", map[string]string{"dev": "dev"})
	globexBE := &fakeBackend{}
	other := secrets.NewBroker(f.db.App)
	for _, b := range []*secrets.Broker{f.broker, other} {
		b.Register(f.tenant, f.envs["testing"], "vault", f.testingBE)
		b.Register(f.tenant, f.envs["prod"], "vault", f.prodBE)
		b.Register(gid, genvs["dev"], "vault", globexBE)
	}
	globex := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "svc", TenantID: gid, EnvironmentID: genvs["dev"], EnvKind: "dev",
	})
	var due []string
	for _, ctx := range []context.Context{f.testing, f.prd, globex} {
		l, err := f.broker.Issue(ctx, req(0))
		if err != nil {
			t.Fatal(err)
		}
		expire(t, f, l.ID)
		due = append(due, l.ID)
	}
	live, err := f.broker.Issue(f.testing, req(0))
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := f.broker.DueScopes(context.Background(), 10)
	if err != nil || len(scopes) != 3 {
		t.Fatalf("due scopes %v %v, want 3", scopes, err)
	}
	var wg sync.WaitGroup
	counts := make([]int, 2)
	for i, b := range []*secrets.Broker{f.broker, other} {
		wg.Go(func() {
			n, err := b.Sweep(context.Background())
			if err != nil {
				t.Errorf("sweep %d: %v", i, err)
			}
			counts[i] = n
		})
	}
	wg.Wait()
	if counts[0]+counts[1] != 3 {
		t.Errorf("sweeps revoked %v, want 3 in total", counts)
	}
	revoked := slices.Concat(f.testingBE.revoked, f.prodBE.revoked, globexBE.revoked)
	slices.Sort(revoked)
	slices.Sort(due)
	if !slices.Equal(revoked, due) {
		t.Fatalf("backend revocations %v, want each due lease once: %v (live %s)", revoked, due, live.ID)
	}
	var audited int
	if err := f.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
		WHERE event_type = 'secret.lease.expired' AND actor = 'surya://lease-reaper#lease-reaper'`).Scan(&audited); err != nil || audited != 3 {
		t.Fatalf("reaper audit records %d (%v), want 3", audited, err)
	}
	if scopes, err := f.broker.DueScopes(context.Background(), 10); err != nil || len(scopes) != 0 {
		t.Fatalf("scopes still due after the sweep: %v %v", scopes, err)
	}
}

// A backend failure in one scope is returned and retried later; other scopes are still swept.
func TestSweepKeepsGoingAndRetries(t *testing.T) {
	f := setup(t)
	a, _ := f.broker.Issue(f.testing, req(0))
	b, _ := f.broker.Issue(f.prd, req(0))
	expire(t, f, a.ID)
	expire(t, f, b.ID)
	f.testingBE.revokeErr = errors.New("backend down")
	n, err := f.broker.Sweep(context.Background())
	if n != 2 || !errors.Is(err, secrets.ErrBackend) {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if len(f.prodBE.revoked) != 1 {
		t.Fatalf("a failing scope stopped the others: %v", f.prodBE.revoked)
	}
	// The unconfirmed revocation makes its scope due again after the grace period, until a later
	// sweep confirms it.
	if _, err := f.db.Admin.Exec(context.Background(), `UPDATE surya.secret_leases
		SET next_retry_at = next_retry_at - $1 * interval '1 second'`, secrets.RetryGrace.Seconds()); err != nil {
		t.Fatal(err)
	}
	if scopes, _ := f.broker.DueScopes(context.Background(), 10); len(scopes) != 1 || scopes[0].EnvironmentID != f.envs["testing"] {
		t.Fatalf("unconfirmed scope not due: %v", scopes)
	}
	f.testingBE.revokeErr = nil
	f.broker.SetClock(func() time.Time { return time.Now().Add(secrets.RetryGrace) })
	if _, err := f.broker.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if scopes, _ := f.broker.DueScopes(context.Background(), 10); len(scopes) != 0 {
		t.Fatalf("confirmed scope still due: %v", scopes)
	}
}

func TestRunReaper(t *testing.T) {
	f := setup(t)
	l, _ := f.broker.Issue(f.testing, req(0))
	expire(t, f, l.ID)
	f.testingBE.revokeErr = errors.New("backend down")
	errs := make(chan error, 8)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.broker.RunReaper(ctx, 20*time.Millisecond, func(err error) { errs <- err }); close(done) }()
	select {
	case err := <-errs:
		if !errors.Is(err, secrets.ErrBackend) {
			t.Fatalf("reaper error %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reaper never ran")
	}
	cancel()
	<-done
	closed := secrets.NewBroker(f.db.App)
	f.db.App.Close()
	if _, err := closed.Sweep(context.Background()); err == nil {
		t.Fatal("sweep without a database reported success")
	}
}
