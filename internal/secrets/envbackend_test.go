package secrets_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/secrets"
)

// TestEnvironmentBackendBinding (Rule 26): each environment leases only from the backend it
// names; a request for another backend is refused and audited; an unknown binding refuses.
func TestEnvironmentBackendBinding(t *testing.T) {
	f := setup(t)
	testingShared, prodShared := &fakeBackend{}, &fakeBackend{}
	f.broker.RegisterShared("idp-testing", testingShared)
	f.broker.RegisterShared("idp-prod", prodShared)
	bound := map[string]string{f.envs["testing"]: "idp-testing", f.envs["prod"]: "idp-prod"}
	lookupErr := error(nil)
	f.broker.EnvBackend = func(_ context.Context, tenant, env string) (string, error) {
		if lookupErr != nil {
			return "", lookupErr
		}
		return bound[env], nil
	}
	r := req(time.Minute)
	r.Backend = secrets.EnvironmentBackend
	for ctx, want := range map[context.Context]*fakeBackend{f.testing: testingShared, f.prd: prodShared} {
		l, err := f.broker.Issue(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := want.issued[l.ID]; !ok {
			t.Fatalf("lease %s came from the wrong backend (%s)", l.ID, l.Backend)
		}
	}
	other := req(time.Minute)
	other.Backend = "idp-prod" // testing asks for prod's backend by name
	if _, err := f.broker.Issue(f.testing, other); !errors.Is(err, secrets.ErrScope) {
		t.Fatalf("foreign backend: %v", err)
	}
	if len(prodShared.issued) != 1 {
		t.Fatalf("prod backend minted for testing: %d", len(prodShared.issued))
	}
	var n int
	_ = f.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
		WHERE event_type = 'secret.lease.refused'`).Scan(&n)
	if n != 1 {
		t.Fatalf("refusal audited %d times", n)
	}
	lookupErr = errors.New("database down")
	if _, err := f.broker.Issue(f.testing, r); !errors.Is(err, secrets.ErrNoBackend) {
		t.Fatalf("lookup failure must refuse: %v", err)
	}
	f.broker.EnvBackend = nil
	if _, err := f.broker.Issue(f.testing, r); !errors.Is(err, secrets.ErrNoBackend) {
		t.Fatalf("environment backend without a binding: %v", err)
	}
}
