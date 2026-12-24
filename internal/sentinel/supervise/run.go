package supervise

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/sentinel"
	"github.com/NagaRameshKB/surya/internal/sentinel/baseline"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Started opens the record of the run in ctx with the goal the agent stated, which is untrusted.
func (m *Monitor) Started(ctx context.Context, a authz.Agent, goal string) error {
	if !Applies(ctx, a) {
		return nil
	}
	if err := m.purge(ctx); err != nil {
		return err
	}
	if _, _, err := m.update(ctx, func(f *stored) {
		if goal != "" {
			f.add(sentinel.Segment{Kind: sentinel.KindGoal, Text: goal})
		}
	}); err != nil {
		return err
	}
	return m.trace(ctx, a, telemetry.Decision{Kind: telemetry.KindState, Summary: "external agent started a run", Action: "TASK_STATE_WORKING", Confidence: 1})
}

// Finished ends the record of a run: a clean, completed one teaches the agent's baseline, and
// its flow is deleted. Nothing depends on it any more, so a failure is only logged.
func (m *Monitor) Finished(ctx context.Context, agent, runID, state string) {
	ctx, a := tenancy.WithRun(ctx, runID), authz.Agent{Name: agent}
	d := telemetry.Decision{Kind: telemetry.KindState, Summary: "external agent ended its run", Action: state, Confidence: 1}
	f, err := m.take(ctx, runID)
	if err == nil {
		if m.Baselines != nil && state == "TASK_STATE_COMPLETED" && len(f.Segments) > 0 && !f.Trimmed && m.clean(ctx, f) {
			d.Checks = append(d.Checks, baseline.LearnRun(ctx, m.Baselines, agent, runID, m.flow(a, f)))
		}
		err = m.trace(ctx, a, d)
	}
	if err != nil {
		m.Log.Error("run record not closed", "run", runID, "err", err.Error())
	}
}

// take deletes the run's flow and returns it; it is empty for a run without one.
func (m *Monitor) take(ctx context.Context, runID string) (f stored, err error) {
	err = tenancy.WithTx(ctx, m.DB, func(tx pgx.Tx) error {
		p, err := tenancy.From(ctx)
		if err != nil {
			return err
		}
		var sealed []byte
		err = tx.QueryRow(ctx, `DELETE FROM surya.agent_run_flows WHERE run_id = $1 RETURNING sealed`, runID).Scan(&sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			f, err = m.Sealer.open(p, runID, sealed)
		}
		return err
	})
	return f, err
}

// clean reports whether the finished run shows no evidence of an attack.
func (m *Monitor) clean(ctx context.Context, f stored) bool {
	fl := m.flow(authz.Agent{}, f)
	for _, s := range f.Segments {
		fl.Allowed = append(fl.Allowed, s.Tool) // the gateway already refused calls outside the record
	}
	return m.Sentinel.Learnable(m.Sentinel.Assess(ctx, fl, 0))
}

// purge deletes flows of this environment that nothing closed: runs that a limit, a stop or a
// crash ended a day ago, and runs older than any run may be.
func (m *Monitor) purge(ctx context.Context) error {
	return tenancy.WithTx(ctx, m.DB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM surya.agent_run_flows f USING surya.agent_runs r
			WHERE r.id = f.run_id AND (r.finished_at < now() - interval '24 hours' OR r.started_at < now() - interval '8 days')`)
		return err
	})
}

// An agent whose runs are hijacked again and again has a problem that ending runs does not solve.
const (
	stopAfter  = 3
	stopWindow = "1 hour"
)

// quarantined starts the detail of a run that the sentinel ended.
const quarantined = "quarantined by sentinel"

func (m *Monitor) stopAgent(ctx context.Context, agent string) error {
	n := 0
	err := tenancy.WithTx(ctx, m.DB, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM surya.agent_runs WHERE agent = $1 AND kind = 'client'
			AND starts_with(detail, $2) AND finished_at > now() - $3::interval`, agent, quarantined, stopWindow).Scan(&n)
	})
	if err != nil || n < stopAfter {
		return err
	}
	return m.Stop(ctx, agent, fmt.Sprintf("%d runs looked hijacked within %s", n, stopWindow))
}
