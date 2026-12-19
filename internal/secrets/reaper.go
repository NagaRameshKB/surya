package secrets

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Scope is one (tenant, environment) that has expired leases or unconfirmed revocations.
type Scope struct {
	TenantID, EnvironmentID, Kind string
}

// sweepScopes bounds the scopes one sweep visits; the rest wait for the next sweep.
const sweepScopes = 200

// DueScopes lists the scopes with due lease work through surya.due_lease_scopes (migration
// 0014). It is the one lease query without a tenant scope, and it returns scope ids only:
// the function runs as surya_reaper, which sees due rows and scope columns, nothing else.
func (b *Broker) DueScopes(ctx context.Context, maxScopes int) ([]Scope, error) {
	tx, err := b.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("secrets: due scopes: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT tenant_id::text, environment_id::text, kind FROM surya.due_lease_scopes($1)`, maxScopes)
	if err != nil {
		return nil, fmt.Errorf("secrets: due scopes: %w", err)
	}
	defer rows.Close()
	var out []Scope
	for rows.Next() {
		var s Scope
		if err := rows.Scan(&s.TenantID, &s.EnvironmentID, &s.Kind); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// reaperPrincipal scopes the reaper to one environment. Like the governor's suspensions, it
// is a system principal: it carries no roles, and RevokeExpired authorizes nothing with it;
// it scopes the transaction (RLS) and names the actor in the audit record.
func reaperPrincipal(s Scope) tenancy.Principal {
	return tenancy.Principal{
		Issuer: "surya://lease-reaper", Subject: "lease-reaper",
		TenantID: s.TenantID, EnvironmentID: s.EnvironmentID, EnvKind: s.Kind,
	}
}

// Sweep revokes expired leases and retries unconfirmed revocations in every due scope, each
// inside its own scope (tenancy.WithTx, audit before act). A failing scope does not stop the
// others; every failure is returned, joined, and the next sweep retries it.
func (b *Broker) Sweep(ctx context.Context) (int, error) {
	scopes, err := b.DueScopes(ctx, sweepScopes)
	if err != nil {
		return 0, err
	}
	total := 0
	var errs []error
	for _, s := range scopes {
		n, err := b.RevokeExpired(tenancy.WithPrincipal(ctx, reaperPrincipal(s)))
		total += n
		if err != nil {
			errs = append(errs, fmt.Errorf("environment %s: %w", s.EnvironmentID, err))
		}
	}
	return total, errors.Join(errs...)
}

// RunReaper sweeps every interval until ctx ends, passing each failure to onErr. Each wait
// adds up to 20 % random jitter, so replicas do not sweep in lock-step (concurrent sweeps are
// safe either way: revoked_at IS NULL and SKIP LOCKED).
func (b *Broker) RunReaper(ctx context.Context, every time.Duration, onErr func(error)) {
	t := time.NewTimer(jitter(every))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := b.Sweep(ctx); err != nil && ctx.Err() == nil {
				onErr(err)
			}
			t.Reset(jitter(every))
		}
	}
}

// jitter returns every plus a random 0-20 %.
func jitter(every time.Duration) time.Duration {
	if every <= 0 {
		return every
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(every/5)+1))
	if err != nil {
		return every
	}
	return every + time.Duration(n.Int64())
}
