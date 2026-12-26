package runs

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// StateHalted ends a client run that the kill switch stopped. A halt is final (client-adapters.md,
// D1): the run never resumes, also after a platform halt is lifted; the agent starts a new run.
const StateHalted = "TASK_STATE_HALTED"

// HaltTimeout bounds how long a gateway waits to record a halted run after it has refused the call.
const HaltTimeout = 2 * time.Second

// Halted ends the caller's working client run id as halted, after a gateway refused one of its
// calls because of the kill switch with scope ("run", "agent" or "platform"). The gateway refuses
// the call whether or not this succeeds: the kill switch never waits on PostgreSQL. A run that is
// not the caller's or no longer working is ErrNotFound.
func (s *Store) Halted(ctx context.Context, id, scope string) error {
	return s.close(ctx, id, StateHalted, scope)
}

// close ends the caller's working client run as state, with the audit record appended in the same
// transaction first (invariant 7). scope is set only for a halt.
func (s *Store) close(ctx context.Context, id, state, scope string) error {
	p, err := tenancy.From(ctx)
	if err != nil {
		return errors.Join(ErrForbidden, err)
	}
	if !uuidRE.MatchString(id) {
		return ErrNotFound
	}
	detail := ""
	if scope != "" {
		detail = "halted by the kill switch (" + scope + ")"
	}
	var agent string
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT agent FROM surya.agent_runs WHERE id = $1 AND kind = $2
			AND requested_by = $3 AND state = $4 FOR UPDATE`, id, KindClient, p.Subject, StateWorking).Scan(&agent)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		payload := map[string]any{"run_id": id, "agent": agent, "state": state}
		if scope != "" {
			payload["scope"] = scope
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "run.finish", Payload: payload}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE surya.agent_runs SET state = $2, detail = coalesce(NULLIF($3, ''), detail), updated_at = $4, finished_at = $4
			WHERE id = $1`, id, state, detail, s.now().UTC())
		return err
	})
	s.forget(p.TenantID + "|" + p.EnvironmentID + "|" + p.Subject + "|" + id)
	switch {
	case errors.Is(err, ErrNotFound):
		return err
	case err != nil:
		return errors.Join(ErrUnavailable, err)
	}
	if s.Watch != nil {
		s.Watch.Finished(ctx, agent, id, state)
	}
	return nil
}

// stateErr is Check's answer for a client run of the caller in state, read with err.
func stateErr(state string, err error) error {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case state == StateWorking:
		return nil
	case state == StateHalted:
		return errors.Join(ErrHalted, killswitch.ErrRunHalted)
	}
	return ErrNotFound
}
