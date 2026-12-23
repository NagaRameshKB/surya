package agents

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Budgets lets a tenant admin lower an agent's month budget in the caller's environment. The
// reviewed budget in the signed record stays the maximum.
type Budgets struct {
	Registry *Registry
	Authz    Authorizer
}

// Budget is one agent's month in one environment.
type Budget struct {
	Agent            string     `json:"agent"`
	ReviewedMicroUSD int64      `json:"reviewed_limit_micro_usd"`
	LimitMicroUSD    int64      `json:"limit_micro_usd"` // what applies: the reviewed limit or a lower one
	SpentMicroUSD    int64      `json:"spent_micro_usd"`
	ReservedMicroUSD int64      `json:"reserved_micro_usd"`
	SetBy            string     `json:"set_by,omitempty"` // who lowered it
	SetAt            *time.Time `json:"set_at,omitempty"`
}

func (s *Budgets) authorize(ctx context.Context, action string) (tenancy.Principal, error) {
	return (&Logins{Authz: s.Authz}).authorize(ctx, action, "")
}

// reviewed returns the month limit of agent's record.
func (s *Budgets) reviewed(ctx context.Context, tx pgx.Tx, p tenancy.Principal, agent string) (int64, error) {
	a, err := s.Registry.scan(p, tx.QueryRow(ctx, selectAgent+` WHERE name = $1`, agent))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return 0, ErrNotFound
	case err != nil:
		return 0, err
	case !a.Verified || !a.Registered():
		return 0, ErrNotFound
	}
	return a.Budget.MonthlyLimitMicroUSD, nil
}

func (s *Budgets) read(ctx context.Context, tx pgx.Tx, p tenancy.Principal, agent string) (Budget, error) {
	b := Budget{Agent: agent}
	var err error
	if b.ReviewedMicroUSD, err = s.reviewed(ctx, tx, p, agent); err != nil {
		return b, err
	}
	b.LimitMicroUSD = b.ReviewedMicroUSD
	var lower int64
	err = tx.QueryRow(ctx, `SELECT limit_micro_usd, set_by, set_at FROM surya.agent_budget_limits WHERE agent = $1`, agent).
		Scan(&lower, &b.SetBy, &b.SetAt)
	if err == nil {
		b.LimitMicroUSD = min(lower, b.ReviewedMicroUSD)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return b, err
	}
	err = tx.QueryRow(ctx, `SELECT coalesce(sum(spent_micro_usd), 0), coalesce(sum(reserved_micro_usd), 0) FROM surya.agent_budgets
		WHERE agent = $1 AND period_start = date_trunc('month', now() AT TIME ZONE 'UTC')::date`, agent).
		Scan(&b.SpentMicroUSD, &b.ReservedMicroUSD)
	return b, err
}

// Get returns agent's budget.
func (s *Budgets) Get(ctx context.Context, agent string) (Budget, error) {
	p, err := s.authorize(ctx, "agent.read")
	if err != nil {
		return Budget{}, err
	}
	var b Budget
	err = tenancy.WithTx(ctx, s.Registry.DB, func(tx pgx.Tx) error {
		b, err = s.read(ctx, tx, p, agent)
		return err
	})
	return b, budgetErr(err)
}

// SetLimit sets agent's month limit in the caller's environment, from 0 (only free models) to the
// reviewed limit, which removes the lower one. More than that needs a reviewed release.
func (s *Budgets) SetLimit(ctx context.Context, agent string, limit int64) (Budget, error) {
	p, err := s.authorize(ctx, "environment.manage")
	if err != nil {
		return Budget{}, err
	}
	var b Budget
	err = tenancy.WithTx(ctx, s.Registry.DB, func(tx pgx.Tx) error {
		most, err := s.reviewed(ctx, tx, p, agent)
		if err != nil {
			return err
		}
		if limit < 0 || limit > most {
			return fmt.Errorf("%w: the limit is 0 to the reviewed %d", ErrInvalid, most)
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "agent.budget", Payload: map[string]any{
			"agent": agent, "limit_micro_usd": limit, "reviewed_limit_micro_usd": most,
		}}); err != nil {
			return err
		}
		if limit == most {
			_, err = tx.Exec(ctx, `DELETE FROM surya.agent_budget_limits WHERE agent = $1`, agent)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO surya.agent_budget_limits (tenant_id, environment_id, agent, limit_micro_usd, set_by)
				VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, environment_id, agent)
				DO UPDATE SET limit_micro_usd = $4, set_by = $5, set_at = clock_timestamp()`,
				p.TenantID, p.EnvironmentID, agent, limit, p.Subject)
		}
		if err != nil {
			return err
		}
		b, err = s.read(ctx, tx, p, agent)
		return err
	})
	return b, budgetErr(err)
}

func budgetErr(err error) error {
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalid) {
		return err
	}
	return errors.Join(ErrUnavailable, err)
}

// Routes registers the budget API on mux behind authn. The environment is the caller's own:
//
//	GET /v1/agents/{name}/budget  this month's limit, spend and holds
//	PUT /v1/agents/{name}/budget  {"limit_micro_usd"} at most the reviewed limit
func (s *Budgets) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	handle(mux, authn, "GET /v1/agents/{name}/budget", http.StatusOK, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Get(r.Context(), r.PathValue("name"))
	})
	handle(mux, authn, "PUT /v1/agents/{name}/budget", http.StatusOK, func(w http.ResponseWriter, r *http.Request) (any, error) {
		var body struct {
			Limit *int64 `json:"limit_micro_usd"`
		}
		if err := httpx.DecodeJSON(w, r, 1024, &body); err != nil || body.Limit == nil {
			return nil, ErrInvalid
		}
		return s.SetLimit(r.Context(), r.PathValue("name"), *body.Limit)
	})
}
