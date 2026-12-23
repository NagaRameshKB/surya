package agents

import (
	"context"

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
