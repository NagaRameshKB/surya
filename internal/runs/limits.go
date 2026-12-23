package runs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ErrOver ends a run that reached a limit of its agent's record. The run can do nothing more;
// the agent may start another one.
var ErrOver = errors.New("runs: the run reached a limit of its agent's record and has ended")

// Live refuses a call of an agent held to its record unless the run in ctx is the agent's, still
// working and within max_run_minutes, and has room for toolCalls more tool calls. Unlike Check it
// always reads the row, so neither limit waits for a cache. Any doubt is a refusal.
func (s *Store) Live(ctx context.Context, a authz.Agent, toolCalls int) error {
	return s.within(ctx, a, toolCalls, false)
}

// CountTool is Live for one tool call and counts it.
func (s *Store) CountTool(ctx context.Context, a authz.Agent) error {
	return s.within(ctx, a, 1, true)
}

func (s *Store) within(ctx context.Context, a authz.Agent, toolCalls int, count bool) error {
	if !a.Enforced() {
		return nil
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return errors.Join(ErrForbidden, err)
	}
	id, now, over := tenancy.RunFrom(ctx), s.now().UTC(), ""
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		var started time.Time
		var used int
		// The row lock makes the count exact when a run calls tools in parallel.
		err := tx.QueryRow(ctx, `SELECT started_at, tool_calls FROM surya.agent_runs
			WHERE id = $1 AND agent = $2 AND finished_at IS NULL FOR UPDATE`, id, a.Name).Scan(&started, &used)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		switch {
		case now.Sub(started) >= a.MaxRun:
			over = fmt.Sprintf("max_run_minutes (%d) reached", int(a.MaxRun.Minutes()))
		case used+toolCalls > a.MaxToolCalls:
			over = fmt.Sprintf("max_tool_calls (%d) reached", a.MaxToolCalls)
		case count:
			_, err = tx.Exec(ctx, `UPDATE surya.agent_runs SET tool_calls = tool_calls + 1 WHERE id = $1`, id)
			return err
		default:
			return nil
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "run.limit", Payload: map[string]any{
			"run_id": id, "agent": a.Name, "reason": over,
		}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE surya.agent_runs SET state = $2, detail = $3, updated_at = $4, finished_at = $4
			WHERE id = $1`, id, StateFailed, over, now)
		return err
	})
	switch {
	case errors.Is(err, ErrNotFound):
		return err
	case err != nil:
		return errors.Join(ErrUnavailable, err)
	case over != "":
		s.forget(p.TenantID + "|" + p.EnvironmentID + "|" + p.Subject + "|" + id)
		return fmt.Errorf("%w: %s", ErrOver, over)
	}
	return nil
}
