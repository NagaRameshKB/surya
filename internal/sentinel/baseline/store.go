// Package baseline stores each agent's learned behaviour profile per tenant and environment
// (docs/design/behaviour-baselines.md). Every query runs in tenancy.WithTx under RLS.
package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Store reads and learns profiles in the caller's tenant environment.
type Store struct {
	DB tenancy.Beginner
}

// Load returns the agent's profile, or nil when it has none yet (a cold baseline).
func (s Store) Load(ctx context.Context, agent string) (*sentinel.Profile, error) {
	var raw string
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT profile FROM surya.agent_baselines WHERE agent = $1`, agent).Scan(&raw)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("baseline: load: %w", err)
	}
	return sentinel.DecodeProfile([]byte(raw))
}

// Learn adds one clean run to the agent's profile. It reports false when the run was already
// learned (a retried activity), and changes nothing then.
func (s Store) Learn(ctx context.Context, agent, runID string, f sentinel.Flow) (bool, error) {
	learned := false
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		p, err := tenancy.From(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO surya.agent_baselines (tenant_id, environment_id, agent)
			VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, p.TenantID, p.EnvironmentID, agent); err != nil {
			return err
		}
		var raw string
		if err := tx.QueryRow(ctx, `SELECT profile FROM surya.agent_baselines WHERE agent = $1 FOR UPDATE`,
			agent).Scan(&raw); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO surya.agent_baseline_runs (tenant_id, environment_id, agent, run_id)
			VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, p.TenantID, p.EnvironmentID, agent, runID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		prof, err := sentinel.DecodeProfile([]byte(raw))
		if err != nil {
			return err
		}
		prof.Learn(f)
		b, err := json.Marshal(prof)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE surya.agent_baselines SET profile = $2, runs = $3, updated_at = clock_timestamp()
			WHERE agent = $1`, agent, string(b), prof.Runs); err != nil {
			return err
		}
		learned = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("baseline: learn: %w", err)
	}
	return learned, nil
}
