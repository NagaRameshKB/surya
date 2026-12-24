package console

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// MaxRuns bounds a run list; MaxTraces bounds the traces returned with one run.
const (
	MaxRuns   = 200
	MaxTraces = 500
)

var (
	runIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	stateRE = regexp.MustCompile(`^TASK_STATE_[A-Z_]{1,32}$`)
)

// Run is the console's view of surya.agent_runs.
type Run struct {
	ID            string     `json:"id"`
	Agent         string     `json:"agent"`
	Kind          string     `json:"kind"` // workflow (orchestrator) or client (OSS-03)
	RequestedBy   string     `json:"requested_by"`
	LaunchedBy    string     `json:"launched_by,omitempty"` // the person behind a client run, if one was named
	State         string     `json:"state"`
	Step          string     `json:"step"`
	Plan          []string   `json:"plan"`
	Proposed      []string   `json:"proposed"`
	SentinelScore float64    `json:"sentinel_score"`
	Detail        string     `json:"detail"`
	StartedAt     time.Time  `json:"started_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

// Check is one policy check of a decision.
type Check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// Trace is one stored decision (already redacted when it was recorded).
type Trace struct {
	Seq        int64     `json:"seq"`
	TraceID    string    `json:"trace_id"`
	SpanID     string    `json:"span_id"`
	Kind       string    `json:"kind"`
	Summary    string    `json:"reasoning_summary"`
	Options    []string  `json:"considered_options"`
	Action     string    `json:"selected_action"`
	Confidence float64   `json:"confidence"`
	Checks     []Check   `json:"policy_checks"`
	InputTrust string    `json:"input_trust"`
	OccurredAt time.Time `json:"occurred_at"`
}

const runCols = `id, agent, kind, requested_by, coalesce(launched_by, ''), state, step, plan, proposed, sentinel_score::float8, detail,
	started_at, updated_at, finished_at FROM surya.agent_runs`

func scanRun(row pgx.Row) (Run, error) {
	var r Run
	var plan, proposed string
	err := row.Scan(&r.ID, &r.Agent, &r.Kind, &r.RequestedBy, &r.LaunchedBy, &r.State, &r.Step, &plan, &proposed, &r.SentinelScore,
		&r.Detail, &r.StartedAt, &r.UpdatedAt, &r.FinishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal([]byte(plan), &r.Plan); err != nil {
		return r, err
	}
	return r, json.Unmarshal([]byte(proposed), &r.Proposed)
}

// Runs lists the environment's most recent runs, optionally in one state.
func (s *Service) Runs(ctx context.Context, state string) ([]Run, error) {
	if state != "" && !stateRE.MatchString(state) {
		return nil, ErrInvalid
	}
	if _, err := s.authorize(ctx, "run.read"); err != nil {
		return nil, err
	}
	out := []Run{}
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+runCols+` WHERE ($1 = '' OR state = $1)
			ORDER BY updated_at DESC LIMIT $2`, state, MaxRuns)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanRun(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// RunDetail returns one run and its traces after seq (0 = from the start).
func (s *Service) RunDetail(ctx context.Context, id string, after int64) (Run, []Trace, error) {
	if !runIDRE.MatchString(id) {
		return Run{}, nil, ErrNotFound
	}
	if _, err := s.authorize(ctx, "run.read"); err != nil {
		return Run{}, nil, err
	}
	var r Run
	var traces []Trace
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		var err error
		if r, err = scanRun(tx.QueryRow(ctx, `SELECT `+runCols+` WHERE id = $1`, id)); err != nil {
			return err
		}
		traces, err = tracesTx(ctx, tx, id, after)
		return err
	})
	return r, traces, err
}

func tracesTx(ctx context.Context, tx pgx.Tx, run string, after int64) ([]Trace, error) {
	rows, err := tx.Query(ctx, `SELECT id, trace_id, span_id, kind, reasoning_summary, considered_options,
		selected_action, confidence::float8, policy_checks, input_trust, occurred_at
		FROM surya.trace_events WHERE run_id = $1 AND id > $2 ORDER BY id LIMIT $3`, run, after, MaxTraces)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Trace{}
	for rows.Next() {
		var t Trace
		var opts, checks string
		if err := rows.Scan(&t.Seq, &t.TraceID, &t.SpanID, &t.Kind, &t.Summary, &opts, &t.Action,
			&t.Confidence, &checks, &t.InputTrust, &t.OccurredAt); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(opts), &t.Options) != nil || json.Unmarshal([]byte(checks), &t.Checks) != nil {
			return nil, errors.New("console: malformed stored trace")
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Service) listRuns(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Runs(r.Context(), r.URL.Query().Get("state"))
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"runs": list})
	return nil
}

func (s *Service) getRun(w http.ResponseWriter, r *http.Request) error {
	run, traces, err := s.RunDetail(r.Context(), r.PathValue("id"), 0)
	if err != nil {
		return err
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"run": run, "traces": traces})
	return nil
}
