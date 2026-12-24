package agents_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/tenancy"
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

// The operators come from the signed record: a retired agent keeps them, an edited row has none
// that could be trusted, and that is an error rather than an empty list.
func TestOperators(t *testing.T) {
	f := setup(t)
	for _, a := range []string{"good", "retired", "edited"} {
		f.must(t, "dev", regtest.ExternalAgent(a))
	}
	f.sql(t, `UPDATE surya.agent_registry SET status = 'retired' WHERE name = 'retired'`)
	f.sql(t, `UPDATE surya.agent_registry SET record = replace(record, '"u-1"', '"u-2"') WHERE name = 'edited'`)
	ctx := f.who("dev", "bob", "", "hitl_reviewer")
	for name, want := range map[string][]string{"good": {"u-1"}, "retired": {"u-1"}, "edited": nil, "unknown": nil} {
		var got []string
		err := tenancy.WithTx(ctx, f.reg.DB, func(tx pgx.Tx) error {
			var err error
			got, err = f.reg.Operators(ctx, tx, name)
			return err
		})
		if !slices.Equal(got, want) || errors.Is(err, agents.ErrUnverified) != (name == "edited") {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}
