package tenancy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const (
	tA = "11111111-1111-4111-8111-111111111111"
	eA = "22222222-2222-4222-8222-222222222222"
)

func good() tenancy.Principal {
	return tenancy.Principal{
		Issuer: "https://idp", Subject: "alice", TenantID: tA, EnvironmentID: eA,
		EnvKind: "dev", Roles: []string{"viewer"},
	}
}

func TestPrincipalValidation(t *testing.T) {
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	if good().Actor() != "https://idp#alice" || !good().HasRole("viewer") || good().HasRole("admin") {
		t.Fatal("helpers")
	}
	bad := map[string]func(*tenancy.Principal){
		"no subject":     func(p *tenancy.Principal) { p.Subject = "" },
		"no issuer":      func(p *tenancy.Principal) { p.Issuer = "" },
		"bad tenant":     func(p *tenancy.Principal) { p.TenantID = "x' OR '1'='1" },
		"uppercase uuid": func(p *tenancy.Principal) { p.TenantID = "11111111-1111-4111-8111-11111111111A" },
		"bad env":        func(p *tenancy.Principal) { p.EnvironmentID = "" },
		"bad env kind":   func(p *tenancy.Principal) { p.EnvKind = "staging" },
	}
	for name, mut := range bad {
		p := good()
		mut(&p)
		if !errors.Is(p.Validate(), tenancy.ErrInvalidPrincipal) {
			t.Errorf("%s: accepted", name)
		}
		if _, err := tenancy.From(tenancy.WithPrincipal(context.Background(), p)); err == nil {
			t.Errorf("%s: From accepted invalid principal", name)
		}
	}
	if _, err := tenancy.From(context.Background()); !errors.Is(err, tenancy.ErrNoPrincipal) {
		t.Error("missing principal must fail closed")
	}
}

func TestWithTxScopesAndNeverLeaks(t *testing.T) {
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	ctx := context.Background()
	pc, _ := pgxpool.ParseConfig("")
	pc.ConnConfig = db.ConnConfigAs("surya_app")
	pc.MaxConns = 1 // force connection reuse
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	p := good()
	p.TenantID, p.EnvironmentID = tid, envs["dev"]
	pctx := tenancy.WithPrincipal(ctx, p)
	var seen int
	err = tenancy.WithTx(pctx, pool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM surya.environments`).Scan(&seen)
	})
	if err != nil || seen != 1 {
		t.Fatalf("scoped read: %d %v", seen, err)
	}
	var tenantGUC string
	var leaked int
	if err := pool.QueryRow(ctx, `SELECT current_setting('surya.tenant_id', true)`).Scan(&tenantGUC); err != nil {
		t.Fatal(err)
	}
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM surya.environments`).Scan(&leaked)
	if tenantGUC != "" || leaked != 0 {
		t.Fatalf("scope leaked to the next user of the connection: guc=%q rows=%d", tenantGUC, leaked)
	}
	if err := tenancy.WithTx(ctx, pool, func(pgx.Tx) error { return nil }); !errors.Is(err, tenancy.ErrNoPrincipal) {
		t.Errorf("WithTx without principal: %v", err)
	}
	boom := errors.New("boom")
	if err := tenancy.WithTx(pctx, pool, func(pgx.Tx) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("fn error must propagate: %v", err)
	}
	pool.Close()
	if err := tenancy.WithTx(pctx, pool, func(pgx.Tx) error { return nil }); err == nil {
		t.Error("closed pool must fail")
	}
}

func TestRunContext(t *testing.T) {
	if tenancy.RunFrom(context.Background()) != "" || tenancy.RunFrom(tenancy.WithRun(context.Background(), "r1")) != "r1" {
		t.Fatal("run context round trip")
	}
}

func TestInEnvironmentKeepsTenantAndSubject(t *testing.T) {
	if _, err := tenancy.InEnvironment(context.Background(), eA, "dev"); !errors.Is(err, tenancy.ErrNoPrincipal) {
		t.Fatalf("no principal: %v", err)
	}
	ctx := tenancy.WithPrincipal(context.Background(), good())
	other := "33333333-3333-4333-8333-333333333333"
	c2, err := tenancy.InEnvironment(ctx, other, "prod")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := tenancy.From(c2)
	if p.EnvironmentID != other || p.EnvKind != "prod" || p.TenantID != tA || p.Subject != "alice" {
		t.Fatalf("rescoped principal: %+v", p)
	}
	for _, bad := range [][2]string{{"x", "dev"}, {other, "staging"}} {
		if _, err := tenancy.InEnvironment(ctx, bad[0], bad[1]); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}
