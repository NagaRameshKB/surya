package runs

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// detailStopped is why EndAll ended a run.
const detailStopped = "the agent was stopped"

// Open lists the open runs of agent, of either kind, in the environment of ctx.
func (s *Store) Open(ctx context.Context, agent string) ([]string, error) {
	var ids []string
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM surya.agent_runs WHERE agent = $1 AND finished_at IS NULL ORDER BY started_at`, agent)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	return ids, nil
}

// EndAll halts every open run of agent with halt and then ends them as failed, with an audit
// record for each. The first error stops it, and a later call goes on with what is still open.
func (s *Store) EndAll(ctx context.Context, agent string, halt func(runID string) error) error {
	ids, err := s.Open(ctx, agent)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := halt(id); err != nil {
			return err
		}
		if err := s.End(ctx, agent, id, detailStopped); err != nil {
			return err
		}
	}
	return nil
}

// End ends an open run of agent as failed, for a reason that is not the agent's own.
func (s *Store) End(ctx context.Context, agent, id, reason string) error {
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "run.finish", Payload: map[string]any{
			"run_id": id, "agent": agent, "state": StateFailed, "reason": reason,
		}}); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE surya.agent_runs SET state = $2, detail = $3, updated_at = $4, finished_at = $4
			WHERE id = $1 AND finished_at IS NULL`, id, StateFailed, reason, s.now().UTC())
		return err
	})
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	return nil
}
