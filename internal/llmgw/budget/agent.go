package budget

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// ErrAgentCap is ErrExhausted for one agent's own month.
var ErrAgentCap = fmt.Errorf("%w: the agent's monthly budget is reached", ErrExhausted)

// Agent is the registered agent a call also counts against, with the limits of its reviewed
// record. The zero value is a caller that is not held to a record.
type Agent struct {
	Name       string
	MonthLimit int64
	RunLimit   int64
}

// agentLimit is the agent's month limit in this environment: the reviewed one ($2), or a
// tenant admin's lower one.
const agentLimit = `LEAST($2::bigint, coalesce((SELECT limit_micro_usd FROM surya.agent_budget_limits WHERE agent = $1), $2::bigint))`

// headroom is what is left of the agent's month.
func (a Agent) headroom(ctx context.Context, tx pgx.Tx, per time.Time) (int64, error) {
	if a.MonthLimit <= 0 || a.RunLimit <= 0 {
		return 0, ErrNoBudget
	}
	var h int64
	err := tx.QueryRow(ctx, `SELECT `+agentLimit+` - coalesce((SELECT spent_micro_usd + reserved_micro_usd
		FROM surya.agent_budgets WHERE agent = $1 AND period_start = $3), 0)`, a.Name, a.MonthLimit, per).Scan(&h)
	return h, err
}

// hold reserves amount from the agent's month. Like the environment's, it is one conditional
// UPDATE, so concurrent runs of the agent can never jointly exceed the limit.
func (a Agent) hold(ctx context.Context, tx pgx.Tx, per time.Time, amount int64) error {
	if a.MonthLimit <= 0 || a.RunLimit <= 0 {
		return ErrNoBudget
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO surya.agent_budgets (tenant_id, environment_id, agent, period_start)
		VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, p.TenantID, p.EnvironmentID, a.Name, per); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE surya.agent_budgets SET reserved_micro_usd = reserved_micro_usd + $4
		WHERE agent = $1 AND period_start = $3 AND spent_micro_usd + reserved_micro_usd + $4 <= `+agentLimit,
		a.Name, a.MonthLimit, per, amount)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrAgentCap
	}
	return err
}

// settleAgent moves a hold of the named agent to its spend.
func settleAgent(ctx context.Context, tx pgx.Tx, agent string, per time.Time, amount, actual int64) error {
	tag, err := tx.Exec(ctx, `UPDATE surya.agent_budgets SET reserved_micro_usd = reserved_micro_usd - $3,
		spent_micro_usd = spent_micro_usd + $4 WHERE agent = $1 AND period_start = $2`, agent, per, amount, actual)
	if err == nil && tag.RowsAffected() != 1 {
		return errors.New("budget: the agent's month is missing")
	}
	return err
}
