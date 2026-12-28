package secrets_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/secrets"
)

// Leases that can never be revoked (their backend left the configuration) back off, so they
// neither keep a later failed revocation from its retry nor fill the audit log.
func TestHopelessRevocationsDoNotBlockOthers(t *testing.T) {
	f := setup(t)
	now := time.Now()
	f.broker.SetClock(func() time.Time { return now })
	f.broker.Register(f.tenant, f.envs["testing"], "gone", &fakeBackend{})
	const stuck = 101 // more than one retry batch
	for range stuck {
		r := req(0)
		r.Backend = "gone"
		if _, err := f.broker.Issue(f.testing, r); err != nil {
			t.Fatal(err)
		}
	}
	f.broker.Register(f.tenant, f.envs["testing"], "gone", &fakeBackend{revokeErr: errors.New("for ever")})
	now = now.Add(10 * time.Minute)
	if _, err := f.broker.RevokeExpired(f.testing); !errors.Is(err, secrets.ErrBackend) {
		t.Fatal(err)
	}
	l, err := f.broker.Issue(f.testing, req(0))
	if err != nil {
		t.Fatal(err)
	}
	f.testingBE.revokeErr = errors.New("a short outage")
	if err := f.broker.Revoke(f.testing, l.ID); !errors.Is(err, secrets.ErrBackend) {
		t.Fatal(err)
	}
	f.testingBE.revokeErr = nil
	for range 3 {
		now = now.Add(secrets.RetryGrace)
		_, _ = f.broker.RevokeExpired(f.testing) // the stuck ones fail every time
	}
	if want := []string{l.ID, l.ID}; !slices.Equal(f.testingBE.revoked, want) {
		t.Fatalf("revocations at the working backend %v, want the failed one retried once", f.testingBE.revoked)
	}
	// A day of sweeps, one every 30 s: each stuck lease is still tried, but about once an hour.
	retries := func() (n int) {
		if err := f.db.Admin.QueryRow(context.Background(), `SELECT max(revoke_attempts) FROM surya.secret_leases`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := retries()
	for range 24 * 6 { // steps of ten minutes: sweeps in between find nothing due
		now = now.Add(10 * time.Minute)
		_, _ = f.broker.RevokeExpired(f.testing)
	}
	if n := retries() - before; n < 20 || n > 30 {
		t.Fatalf("%d retries of one lease in a day, want about one an hour", n)
	}
}

// A lease that waits for its next retry does not make its environment due, so environments with
// hopeless leases cannot crowd the others out of a sweep.
func TestBackedOffLeaseDoesNotMakeItsScopeDue(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	l, err := f.broker.Issue(f.testing, req(0))
	if err != nil {
		t.Fatal(err)
	}
	f.testingBE.revokeErr = errors.New("for ever")
	if err := f.broker.Revoke(f.testing, l.ID); !errors.Is(err, secrets.ErrBackend) {
		t.Fatal(err)
	}
	due := func(want int) {
		t.Helper()
		if s, err := f.broker.DueScopes(ctx, 10); err != nil || len(s) != want {
			t.Fatalf("due scopes %v %v, want %d", s, err, want)
		}
	}
	due(0)
	for _, next := range []string{`now() - interval '1 second'`, `NULL`} { // NULL: revoked before migration 0026
		if _, err := f.db.Admin.Exec(ctx, `UPDATE surya.secret_leases SET next_retry_at = `+next); err != nil {
			t.Fatal(err)
		}
		due(1)
	}
}
