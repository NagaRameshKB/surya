package agents

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// BoundLogins returns the logins (issuer#subject, as audited) that belong to a registered agent of
// the caller's environment, by the rules Resolver applies. Callers authorize the read.
func (r *Registry) BoundLogins(ctx context.Context) ([]string, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return nil, err
	}
	out := []string{}
	err = tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		records, err := r.ListTx(ctx, tx)
		if err != nil {
			return err
		}
		external := map[string]bool{}
		for _, a := range records {
			external[a.Name] = a.Registered() && a.External()
		}
		rows, err := tx.Query(ctx, `SELECT `+loginCols+` FROM surya.agent_logins l`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			l, err := r.scanLogin(p, rows)
			if err != nil {
				return err
			}
			if l.Verified && l.Status == LoginActive && external[l.Agent] {
				out = append(out, tenancy.Principal{Issuer: l.Issuer, Subject: l.Subject}.Actor())
			}
		}
		return rows.Err()
	})
	return out, err
}

// ErrUnverified reports a stored record whose signature does not verify.
var ErrUnverified = errors.New("agents: the agent's record does not verify")

// Operators returns the operators in the record of agent name, retired ones included, and none
// for an agent without a record. tx must come from tenancy.WithTx.
func (r *Registry) Operators(ctx context.Context, tx pgx.Tx, name string) ([]string, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return nil, err
	}
	a, err := r.scan(p, tx.QueryRow(ctx, selectAgent+` WHERE name = $1`, name))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, err
	case !a.Verified:
		return nil, ErrUnverified
	case a.Owner == nil:
		return nil, nil
	}
	return a.Owner.Operators, nil
}
