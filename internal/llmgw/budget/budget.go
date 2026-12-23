// Package budget implements FinOps budgets for model calls: an atomic reservation of the
// worst-case cost before the call and reconciliation with actual usage afterwards. An
// environment without a budget is denied (fail closed). (M2)
package budget

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Errors.
var (
	ErrNoBudget  = errors.New("budget: no budget configured for this environment")
	ErrExhausted = errors.New("budget: exhausted")
	ErrInvalid   = errors.New("budget: invalid amount")
	// ErrRunCap is ErrExhausted for one run's share (environments.per_run_budget_micro_usd, or the agent's own).
	ErrRunCap = fmt.Errorf("%w: per-run cap reached", ErrExhausted)
)

// Reservation is an in-flight hold.
type Reservation struct {
	ID     string
	Amount int64
}

// Ledger is the Postgres-backed budget store.
type Ledger struct {
	DB  tenancy.Beginner
	Now func() time.Time
}

func (l *Ledger) period() time.Time {
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	t := now().UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// carry creates this month's row from the latest earlier limit, if one exists.
const carry = `INSERT INTO surya.llm_budgets (tenant_id, environment_id, period_start, limit_micro_usd)
	SELECT tenant_id, environment_id, $1::date, limit_micro_usd FROM surya.llm_budgets
	WHERE period_start < $1::date ORDER BY period_start DESC LIMIT 1
	ON CONFLICT DO NOTHING`

// SetLimit sets the current month's limit. Callers must authorize environment.manage.
func (l *Ledger) SetLimit(ctx context.Context, limit int64) error {
	if limit < 0 {
		return ErrInvalid
	}
	return tenancy.WithTx(ctx, l.DB, func(tx pgx.Tx) error {
		p, _ := tenancy.From(ctx)
		_, err := tx.Exec(ctx, `INSERT INTO surya.llm_budgets
			(tenant_id, environment_id, period_start, limit_micro_usd) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id, environment_id, period_start) DO UPDATE SET limit_micro_usd = $4`,
			p.TenantID, p.EnvironmentID, l.period(), limit)
		return err
	})
}

// Headroom returns limit - spent - reserved for the current month: the environment's, or the
// agent's if that is less.
func (l *Ledger) Headroom(ctx context.Context, a Agent) (int64, error) {
	var h int64
	err := tenancy.WithTx(ctx, l.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, carry, l.period()); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT limit_micro_usd - spent_micro_usd - reserved_micro_usd
			FROM surya.llm_budgets WHERE period_start = $1`, l.period()).Scan(&h)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoBudget
		}
		if err != nil || a.Name == "" {
			return err
		}
		own, err := a.headroom(ctx, tx, l.period())
		h = min(h, own)
		return err
	})
	return h, err
}

// Reserve atomically holds amount. The conditional UPDATE is a single statement, so
// concurrent reservations can never jointly exceed the limit. Inside an agent run (run id in
// ctx) the run's own spend plus holds is also bounded by the environment's per-run cap (M6),
// serialized per run by a transaction-scoped advisory lock. An agent held to its record must fit
// its own month and its own run limit in the same transaction. Every path locks in one order:
// run, agent, environment.
func (l *Ledger) Reserve(ctx context.Context, amount int64, a Agent) (Reservation, error) {
	if amount <= 0 {
		return Reservation{}, ErrInvalid
	}
	var r Reservation
	err := tenancy.WithTx(ctx, l.DB, func(tx pgx.Tx) error {
		per := l.period()
		if _, err := tx.Exec(ctx, carry, per); err != nil {
			return err
		}
		run := tenancy.RunFrom(ctx)
		if err := runCap(ctx, tx, per, run, amount, a.RunLimit); err != nil {
			return err
		}
		if a.Name != "" {
			if err := a.hold(ctx, tx, per, amount); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE surya.llm_budgets SET reserved_micro_usd = reserved_micro_usd + $2
			WHERE period_start = $1 AND spent_micro_usd + reserved_micro_usd + $2 <= limit_micro_usd`,
			per, amount)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM surya.llm_budgets WHERE period_start = $1)`,
				per).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNoBudget
			}
			return ErrExhausted
		}
		p, _ := tenancy.From(ctx)
		r.Amount = amount
		return tx.QueryRow(ctx, `INSERT INTO surya.llm_reservations
			(tenant_id, environment_id, period_start, amount_micro_usd, run_id, agent)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''), NULLIF($6, '')) RETURNING id::text`,
			p.TenantID, p.EnvironmentID, per, amount, run, a.Name).Scan(&r.ID)
	})
	return r, err
}

// Settle releases the hold and charges actual (0 releases without charge). Settling twice
// is a no-op, so retries are safe.
func (l *Ledger) Settle(ctx context.Context, r Reservation, actual int64) error {
	if actual < 0 {
		return ErrInvalid
	}
	return tenancy.WithTx(ctx, l.DB, func(tx pgx.Tx) error {
		var per time.Time
		var amount int64
		var agent string
		err := tx.QueryRow(ctx, `UPDATE surya.llm_reservations SET settled_at = now(), actual_micro_usd = $2
			WHERE id = $1 AND settled_at IS NULL RETURNING period_start, amount_micro_usd, coalesce(agent, '')`,
			r.ID, actual).Scan(&per, &amount, &agent)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if agent != "" {
			if err := settleAgent(ctx, tx, agent, per, amount, actual); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE surya.llm_budgets SET reserved_micro_usd = reserved_micro_usd - $2,
			spent_micro_usd = spent_micro_usd + $3 WHERE period_start = $1`, per, amount, actual)
		return err
	})
}

// runCap refuses amount when run's spend and holds this month would exceed the per-run cap
// of the caller's environment or the agent's own run limit, whichever is less (0 = no cap).
// Outside a run it does nothing.
func runCap(ctx context.Context, tx pgx.Tx, per time.Time, run string, amount, own int64) error {
	if run == "" {
		return nil
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	var limit int64
	if err := tx.QueryRow(ctx, `SELECT per_run_budget_micro_usd FROM surya.environments WHERE id = $1`,
		p.EnvironmentID).Scan(&limit); err != nil {
		return err // no environment row: fail closed
	}
	if own > 0 && (limit == 0 || own < limit) {
		limit = own
	}
	if limit == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		p.TenantID+"/"+p.EnvironmentID+"/"+run); err != nil {
		return err
	}
	var used int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(sum(coalesce(actual_micro_usd, amount_micro_usd)), 0)
		FROM surya.llm_reservations WHERE run_id = $1 AND period_start = $2`, run, per).Scan(&used); err != nil {
		return err
	}
	if used+amount > limit {
		return ErrRunCap
	}
	return nil
}
