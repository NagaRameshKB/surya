package hitl

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Consume atomically spends an approved approval for exactly this call, in the run it was asked
// for (runID is "" for a call outside any run). It is the only way a gated call proceeds, and it
// can succeed once. The run is part of the match because halts, budgets and leases follow the run
// that the call names: spent elsewhere, an approval would outlive the halt of its own run.
func (s *Store) Consume(ctx context.Context, id, tool, argsSHA, requestedBy, runID string) error {
	return tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		a, err := scan(tx.QueryRow(ctx, `SELECT `+cols+` WHERE id::text = $1 FOR UPDATE`, id))
		if err != nil {
			return ErrNotApproved
		}
		if a.Status != "approved" || a.Tool != tool || a.ArgsSHA256 != argsSHA ||
			a.RequestedBy != requestedBy || a.RunID != runID || !s.now().Before(a.ExpiresAt) {
			return ErrNotApproved
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "hitl.consumed", Payload: map[string]any{
			"approval_id": a.ID, "tool": tool, "args_sha256": argsSHA, "approved_by": a.DecidedBy, "run_id": a.RunID,
		}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE surya.hitl_approvals SET status = 'consumed' WHERE id::text = $1`, id)
		return err
	})
}
