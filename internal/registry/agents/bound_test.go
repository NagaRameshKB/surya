package agents_test

import (
	"context"
	"slices"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/regtest"
)

// BoundLogins agrees with the resolver: pending, edited and retired ones do not count.
func TestBoundLogins(t *testing.T) {
	f := setup(t)
	s := f.logins(t)
	for _, a := range []string{"good", "retired", "edited"} {
		f.must(t, "dev", regtest.ExternalAgent(a))
		if _, err := s.Bind(f.who("dev", "ann", "", "tenant_admin"), a, "", "svc-"+a); err != nil {
			t.Fatal(err)
		}
	}
	f.must(t, "prod", regtest.ExternalAgent("good"))
	if _, err := s.Bind(f.who("prod", "ann", "mfa", "tenant_admin"), "good", "", "svc-pending"); err != nil {
		t.Fatal(err)
	}
	f.sql(t, `UPDATE surya.agent_registry SET status = 'retired' WHERE name = 'retired'`)
	f.sql(t, `UPDATE surya.agent_logins SET subject = 'svc-stolen' WHERE agent = 'edited'`)
	for env, want := range map[string][]string{"dev": {idp + "#svc-good"}, "prod": {}} {
		if got, err := f.reg.BoundLogins(f.who(env, "v", "", "viewer")); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v", env, got, err)
		}
	}
	if _, err := f.reg.BoundLogins(context.Background()); err == nil {
		t.Error("no caller")
	}
}
