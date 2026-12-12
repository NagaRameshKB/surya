package secrets

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type leaseRow struct {
	g       Grant
	backend string
}

// Revoke revokes one active lease in the principal's environment.
func (b *Broker) Revoke(ctx context.Context, leaseID string) error {
	n, err := b.revokeWhere(ctx, "revoked", `id = $1`, leaseID)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// RevokeTask revokes every active lease of a task (used by the kill switch, M4).
func (b *Broker) RevokeTask(ctx context.Context, taskID string) (int, error) {
	return b.revokeWhere(ctx, "revoked", `task_id = $1`, taskID)
}

// RevokeExpired is the reaper: it revokes leases whose expiry has passed, so backends whose
// credentials do not expire on their own (or sessions that outlive a password) are cleaned up.
func (b *Broker) RevokeExpired(ctx context.Context) (int, error) {
	return b.revokeWhere(ctx, "expired", `expires_at <= $1`, b.now().UTC())
}

// revokeWhere marks matching active leases revoked and audits them in one transaction (audit
// before act), then revokes each credential at its backend. Backend failures are joined into
// the returned error so they are never silent.
func (b *Broker) revokeWhere(ctx context.Context, reason, cond string, arg any) (int, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return 0, err
	}
	var rows []leaseRow
	err = tenancy.WithTx(ctx, b.db, func(tx pgx.Tx) error {
		r, err := tx.Query(ctx, `
			UPDATE surya.secret_leases SET revoked_at = now()
			WHERE revoked_at IS NULL AND `+cond+`
			RETURNING id::text, task_id, tool, target, backend, expires_at`, arg)
		if err != nil {
			return err
		}
		for r.Next() {
			lr := leaseRow{g: Grant{TenantID: p.TenantID, EnvironmentID: p.EnvironmentID}}
			if err := r.Scan(&lr.g.LeaseID, &lr.g.TaskID, &lr.g.Tool, &lr.g.Target, &lr.backend,
				&lr.g.ExpiresAt); err != nil {
				r.Close()
				return err
			}
			rows = append(rows, lr)
		}
		r.Close()
		if err := r.Err(); err != nil {
			return err
		}
		for _, lr := range rows {
			ev := leaseEvent("secret.lease."+reason, lr.g, lr.backend)
			if _, err := audit.Append(ctx, tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("secrets: revoke: %w", err)
	}
	var errs []error
	for _, lr := range rows {
		be, err := b.backend(p, lr.backend)
		if err == nil {
			err = be.Revoke(ctx, lr.g)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("lease %s: %w", lr.g.LeaseID, err))
		}
	}
	if len(errs) > 0 {
		return len(rows), fmt.Errorf("%w: %w", ErrBackend, errors.Join(errs...))
	}
	return len(rows), nil
}

// SetClock overrides the broker's clock (tests and deterministic replay).
func (b *Broker) SetClock(now func() time.Time) { b.now = now }
