package tenancy

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Beginner is satisfied by *pgxpool.Pool, *pgx.Conn and pgx.Tx.
type Beginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// WithTx runs fn in a transaction whose Row-Level-Security scope is the principal in ctx.
// The scope GUCs are set with is_local = true, so they vanish at commit/rollback and can never
// leak to the next user of a pooled connection.
func WithTx(ctx context.Context, db Beginner, fn func(pgx.Tx) error) error {
	p, err := From(ctx)
	if err != nil {
		return err
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("tenancy: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx,
		`SELECT set_config('surya.tenant_id', $1, true), set_config('surya.environment_id', $2, true)`,
		p.TenantID, p.EnvironmentID)
	if err != nil {
		return fmt.Errorf("tenancy: set scope: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
