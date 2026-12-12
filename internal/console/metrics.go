package console

import (
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Window is the metrics summary's look-back.
const Window = 24 * time.Hour

// Metrics is the Mission Control header: outcomes, cost, cache and governance load.
type Metrics struct {
	WindowSeconds    int64            `json:"window_seconds"`
	RunsByState      map[string]int64 `json:"runs_by_state"`
	SuccessRate      *float64         `json:"success_rate"` // completed / finished; nil with no finished run
	ActiveRuns       int64            `json:"active_runs"`
	AvgSentinel      float64          `json:"avg_sentinel_score"`
	LLMCalls         int64            `json:"llm_calls"`
	CacheHits        int64            `json:"cache_hits"`
	CacheHitRate     *float64         `json:"cache_hit_rate"` // hits / (hits + calls)
	CostMicroUSD     int64            `json:"cost_micro_usd"`
	BudgetMicroUSD   *int64           `json:"budget_limit_micro_usd"` // this month; nil = no budget row
	SpentMicroUSD    int64            `json:"budget_spent_micro_usd"`
	PendingApprovals int64            `json:"pending_approvals"`
	Halted           int64            `json:"halt_events"`
}

// Summary computes Metrics for the caller's environment over the last Window.
func (s *Service) Summary(ctx context.Context) (Metrics, error) {
	if _, err := s.authorize(ctx, "run.read"); err != nil {
		return Metrics{}, err
	}
	now := s.now()
	since := now.Add(-Window)
	m := Metrics{WindowSeconds: int64(Window / time.Second), RunsByState: map[string]int64{}}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT state, count(*) FROM surya.agent_runs
			WHERE updated_at >= $1 GROUP BY state`, since)
		if err != nil {
			return err
		}
		for rows.Next() {
			var st string
			var n int64
			if err := rows.Scan(&st, &n); err != nil {
				rows.Close()
				return err
			}
			m.RunsByState[st] = n
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var completed, finished int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE finished_at IS NULL),
			count(*) FILTER (WHERE finished_at IS NOT NULL AND state = 'TASK_STATE_COMPLETED'),
			count(*) FILTER (WHERE finished_at IS NOT NULL), coalesce(avg(sentinel_score), 0)::float8
			FROM surya.agent_runs WHERE updated_at >= $1`, since).
			Scan(&m.ActiveRuns, &completed, &finished, &m.AvgSentinel); err != nil {
			return err
		}
		if finished > 0 {
			r := float64(completed) / float64(finished)
			m.SuccessRate = &r
		}
		// The ledger is tenant-scoped; the environment filter is explicit here.
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type = 'llm.complete'),
			count(*) FILTER (WHERE event_type = 'llm.cache_hit'),
			coalesce(sum(CASE WHEN event_type = 'llm.complete'
				THEN (payload::jsonb ->> 'cost_micro_usd')::bigint END), 0),
			count(*) FILTER (WHERE event_type IN ('killswitch.halt'))
			FROM surya.audit_records
			WHERE environment_id = surya.current_environment() AND occurred_at >= $1
			  AND event_type IN ('llm.complete', 'llm.cache_hit', 'killswitch.halt')`, since).
			Scan(&m.LLMCalls, &m.CacheHits, &m.CostMicroUSD, &m.Halted); err != nil {
			return err
		}
		if t := m.LLMCalls + m.CacheHits; t > 0 {
			r := float64(m.CacheHits) / float64(t)
			m.CacheHitRate = &r
		}
		err = tx.QueryRow(ctx, `SELECT limit_micro_usd, spent_micro_usd FROM surya.llm_budgets
			WHERE period_start = date_trunc('month', $1::timestamptz AT TIME ZONE 'UTC')::date`, now).
			Scan(&m.BudgetMicroUSD, &m.SpentMicroUSD)
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM surya.hitl_approvals
			WHERE status = 'pending' AND expires_at > $1`, now).Scan(&m.PendingApprovals)
	})
	return m, err
}

func (s *Service) metrics(w http.ResponseWriter, r *http.Request) error {
	m, err := s.Summary(r.Context())
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, m)
	return nil
}
