//go:build integration

package integration

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// TestLeaseReaperRevokesAcrossTenants (issue #45): two reapers, as two agentgw replicas run
// them, find expired leases in every tenant without bypassing RLS and drop the real database
// roles behind them; a live lease keeps its role, and every revocation is audited.
func TestLeaseReaperRevokesAcrossTenants(t *testing.T) {
	db := testpg.New(t)
	ctx := context.Background()
	tpl := "tpl_" + db.Name
	if _, err := db.Admin.Exec(ctx, `CREATE ROLE `+tpl+` NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+tpl) })
	be := &secrets.PostgresRoles{Admin: db.Admin, Templates: map[string]string{"orders-ro": tpl}}
	reapers := []*secrets.Broker{secrets.NewBroker(db.App), secrets.NewBroker(db.App)}
	for _, b := range reapers {
		b.RegisterShared("pg", be)
	}
	issue := func(tenant, env, kind string) string {
		t.Helper()
		pctx := tenancy.WithPrincipal(ctx, tenancy.Principal{
			Issuer: "https://idp", Subject: "svc",
			TenantID: tenant, EnvironmentID: env, EnvKind: kind,
		})
		l, err := reapers[0].Issue(pctx, secrets.Request{Backend: "pg", TaskID: "t", Tool: "db/query", Target: "orders-ro", TTL: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		return l.ID
	}
	acme, aenvs := db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	globex, genvs := db.Seed(t, "globex", map[string]string{"dev": "dev"})
	expired := []string{issue(acme, aenvs["dev"], "dev"), issue(acme, aenvs["prod"], "prod"), issue(globex, genvs["dev"], "dev")}
	live := issue(globex, genvs["dev"], "dev")
	for _, id := range expired {
		if _, err := db.Admin.Exec(ctx, `UPDATE surya.secret_leases SET issued_at = now() - interval '10 minutes',
			expires_at = now() - interval '9 minutes' WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	roleExists := func(id string) bool {
		var n int
		_ = db.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname = $1`, secrets.RoleName(id)).Scan(&n)
		return n == 1
	}
	for _, id := range append([]string{live}, expired...) {
		if !roleExists(id) {
			t.Fatalf("lease role %s missing before the sweep", id)
		}
	}

	rctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for _, b := range reapers {
		wg.Go(func() {
			b.RunReaper(rctx, 20*time.Millisecond, func(err error) { t.Errorf("reaper: %v", err) })
		})
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		scopes, err := reapers[0].DueScopes(ctx, 10)
		if err == nil && len(scopes) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("leases still due after 10 s: %v %v", scopes, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	wg.Wait()
	for _, id := range expired {
		if roleExists(id) {
			t.Errorf("expired lease %s still has its database role", id)
		}
	}
	if !roleExists(live) {
		t.Error("the reaper dropped a live lease's role")
	}
	var audited int
	if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'secret.lease.expired'
		AND actor = 'surya://lease-reaper#lease-reaper'`).Scan(&audited); err != nil || audited != len(expired) {
		t.Fatalf("%d reaper audit records (%v), want %d: each lease marked once", audited, err, len(expired))
	}
}
