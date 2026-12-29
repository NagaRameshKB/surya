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
	sealed  []byte // revocation_handle, opened only to revoke
}

// Revoke revokes one active lease in the principal's environment.
func (b *Broker) Revoke(ctx context.Context, leaseID string) error {
	n, err := b.revokeWhere(ctx, "revoked", `id = $1`, leaseID)
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

// RevokeTask revokes every active lease of a task (used by the kill switch, M4), and retries
// any earlier revocation in the environment that its backend has not confirmed.
func (b *Broker) RevokeTask(ctx context.Context, taskID string) (int, error) {
	n, err := b.revokeWhere(ctx, "revoked", `task_id = $1`, taskID)
	return n, errors.Join(err, b.retryUnconfirmed(ctx))
}

// RevokeExpired is the reaper: it revokes leases whose expiry has passed, so backends whose
// credentials do not expire on their own (or sessions that outlive a password) are cleaned up,
// and retries revocations whose backend call failed before.
func (b *Broker) RevokeExpired(ctx context.Context) (int, error) {
	n, err := b.revokeWhere(ctx, "expired", `expires_at <= $1`, b.now().UTC())
	return n, errors.Join(err, b.retryUnconfirmed(ctx))
}

// RetryGrace is how long a revoked lease waits for its first backend call before a sweep
// retries it, so a sweep does not race a revocation still in flight.
const RetryGrace = 30 * time.Second

// retryBatch bounds one retry sweep. Every retry doubles a lease's wait, up to maxBackoff, so
// leases that can never be revoked make room for the others and are still tried once in a while
// (their backend may come back).
const (
	retryBatch = 100
	maxBackoff = time.Hour
)

// revokeWhere marks matching active leases revoked and audits them in one transaction (audit
// before act), then revokes each credential at its backend and records the confirmation.
// Backend failures are joined into the returned error so they are never silent, and the
// unconfirmed leases are retried by later sweeps.
func (b *Broker) revokeWhere(ctx context.Context, reason, cond string, arg any) (int, error) {
	rows, err := b.mark(ctx, reason, `
		UPDATE surya.secret_leases SET revoked_at = $2, next_retry_at = $3
		WHERE revoked_at IS NULL AND `+cond+`
		RETURNING id::text, task_id, tool, target, backend, expires_at, revocation_handle`, arg, b.now().UTC(), b.now().UTC().Add(RetryGrace))
	if err != nil {
		return 0, fmt.Errorf("secrets: revoke: %w", err)
	}
	return len(rows), b.revokeAtBackends(ctx, rows)
}

// retryUnconfirmed retries backend revocation of leases revoked earlier whose backend call
// failed (or never ran), the longest due first. Each retry is audited, and the next one
// scheduled, before it is attempted.
func (b *Broker) retryUnconfirmed(ctx context.Context) error {
	rows, err := b.mark(ctx, "revoke_retried", `
		UPDATE surya.secret_leases SET revoke_attempts = revoke_attempts + 1,
		  next_retry_at = $1::timestamptz + least($2 * power(2, least(revoke_attempts + 1, 20)), $3) * interval '1 second'
		WHERE id IN (SELECT id FROM surya.secret_leases
		  WHERE revoked_at IS NOT NULL AND backend_revoked_at IS NULL AND coalesce(next_retry_at, revoked_at) <= $1
		  ORDER BY coalesce(next_retry_at, revoked_at) LIMIT `+fmt.Sprint(retryBatch)+` FOR UPDATE SKIP LOCKED)
		RETURNING id::text, task_id, tool, target, backend, expires_at, revocation_handle`,
		b.now().UTC(), RetryGrace.Seconds(), maxBackoff.Seconds())
	if err != nil {
		return fmt.Errorf("secrets: revoke retry: %w", err)
	}
	return b.revokeAtBackends(ctx, rows)
}

// mark runs q in the principal's scope and audits each returned lease as secret.lease.<reason>.
func (b *Broker) mark(ctx context.Context, reason, q string, args ...any) ([]leaseRow, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return nil, err
	}
	var rows []leaseRow
	err = tenancy.WithTx(ctx, b.db, func(tx pgx.Tx) error {
		r, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		for r.Next() {
			lr := leaseRow{g: Grant{TenantID: p.TenantID, EnvironmentID: p.EnvironmentID}}
			if err := r.Scan(&lr.g.LeaseID, &lr.g.TaskID, &lr.g.Tool, &lr.g.Target, &lr.backend,
				&lr.g.ExpiresAt, &lr.sealed); err != nil {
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
			if _, err := audit.Append(ctx, tx, leaseEvent("secret.lease."+reason, lr.g, lr.backend)); err != nil {
				return err
			}
		}
		return nil
	})
	return rows, err
}

// revokeAtBackends revokes each credential at its backend and confirms the ones that worked.
func (b *Broker) revokeAtBackends(ctx context.Context, rows []leaseRow) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	var errs []error
	var done []string
	for _, lr := range rows {
		be, err := b.backend(p, lr.backend)
		if err == nil {
			err = b.openHandle(&lr)
		}
		if err == nil {
			err = be.Revoke(ctx, lr.g)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("lease %s: %w", lr.g.LeaseID, err))
			continue
		}
		done = append(done, lr.g.LeaseID)
	}
	if len(done) > 0 {
		err := tenancy.WithTx(ctx, b.db, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE surya.secret_leases SET backend_revoked_at = $2, revocation_handle = NULL
				WHERE id::text = ANY($1) AND backend_revoked_at IS NULL`, done, b.now().UTC())
			return err
		})
		if err != nil { // the credentials are revoked; a later sweep re-confirms them
			errs = append(errs, fmt.Errorf("confirm: %w", err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrBackend, errors.Join(errs...))
	}
	return nil
}

// openHandle opens the lease row's sealed revocation handle into lr.g.Handle. A handle that
// cannot be opened fails this lease's revocation (it stays unconfirmed and is retried).
func (b *Broker) openHandle(lr *leaseRow) error {
	if len(lr.sealed) == 0 {
		return nil
	}
	if b.Sealer == nil {
		return fmt.Errorf("%w: no sealer is configured", ErrSeal)
	}
	h, err := b.Sealer.open(lr.g, lr.backend, lr.sealed)
	lr.g.Handle = h
	return err
}

// SetClock overrides the broker's clock (tests and deterministic replay).
func (b *Broker) SetClock(now func() time.Time) { b.now = now }
