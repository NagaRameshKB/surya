//go:build chaos

package chaos

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// countingBackend is a secret backend that counts revocations.
type countingBackend struct{ revoked atomic.Int64 }

func (b *countingBackend) Issue(context.Context, secrets.Grant) (secrets.Credential, error) {
	return secrets.Credential{Kind: "bearer", Secret: "s"}, nil
}

func (b *countingBackend) Revoke(context.Context, secrets.Grant) error {
	b.revoked.Add(1)
	return nil
}

// TestReaperPostgresOutageNoRevokeWithoutAudit (issue #45): while PostgreSQL is unreachable the
// lease reaper revokes nothing (it cannot audit first) and reports the failure; once the
// database is back, the same expired lease is revoked once and audited.
func TestReaperPostgresOutageNoRevokeWithoutAudit(t *testing.T) {
	db := testpg.New(t)
	ctx := context.Background()
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	cc := db.ConnConfigAs("surya_app")
	pg := newProxy(t, net.JoinHostPort(cc.Host, fmt.Sprint(cc.Port)))
	pc, err := pgxpool.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig = cc.Copy()
	pc.ConnConfig.Host, pc.ConnConfig.Port = "127.0.0.1", uint16(pg.ln.Addr().(*net.TCPAddr).Port)
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	be := &countingBackend{}
	b := secrets.NewBroker(pool)
	b.Register(tid, envs["dev"], "vault", be)
	pctx := tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "https://idp", Subject: "svc",
		TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev",
	})
	l, err := b.Issue(pctx, secrets.Request{Backend: "vault", TaskID: "t", Tool: "demo/read", Target: "orders", TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Admin.Exec(ctx, `UPDATE surya.secret_leases SET issued_at = now() - interval '10 minutes',
		expires_at = now() - interval '9 minutes' WHERE id = $1`, l.ID); err != nil {
		t.Fatal(err)
	}

	pg.cut()
	for range 3 {
		sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if _, err := b.Sweep(sctx); err == nil {
			t.Fatal("sweep reported success with the database unreachable")
		}
		cancel()
	}
	if n := be.revoked.Load(); n != 0 {
		t.Fatalf("revoked %d credentials with the database (and its audit ledger) down", n)
	}
	pg.restore()
	waitFor(t, "the sweep to succeed after the outage", func() bool {
		n, err := b.Sweep(ctx)
		return err == nil && n == 1
	})
	var audited int
	if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'secret.lease.expired'`).Scan(&audited); err != nil ||
		audited != 1 || be.revoked.Load() != 1 {
		t.Fatalf("after recovery: %d audit records, %d revocations (%v)", audited, be.revoked.Load(), err)
	}
}
