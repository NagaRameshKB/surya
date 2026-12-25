package release

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// EvalResult is one regression, red-team or benign case of an eval run.
type EvalResult struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"` // regression | injection | redteam | benign
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// EvalRun is the recorded outcome of the eval gate for one digest in a testing environment.
type EvalRun struct {
	ID            string       `json:"id"`
	Digest        string       `json:"digest"`
	Passed        bool         `json:"passed"`
	CasesPassed   int          `json:"cases_passed"`
	CasesTotal    int          `json:"cases_total"`
	RedteamCaught int          `json:"redteam_caught"`
	RedteamTotal  int          `json:"redteam_total"`
	BenignFlagged int          `json:"benign_flagged"`
	Results       []EvalResult `json:"results"`
	RequestedBy   string       `json:"requested_by"`
	FinishedAt    time.Time    `json:"finished_at"`
}

// RecordEval appends an eval run for the caller's environment, which must be testing-kind.
// The audit record precedes the row; rows are insert-only.
func (s *Service) RecordEval(ctx context.Context, run EvalRun) (EvalRun, error) {
	if !uuidRE.MatchString(run.ID) || !digestRE.MatchString(run.Digest) || run.Results == nil {
		return EvalRun{}, ErrInvalid
	}
	results, err := json.Marshal(run.Results)
	if err != nil {
		return EvalRun{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	p, err := tenancy.From(ctx)
	if err != nil {
		return EvalRun{}, err
	}
	err = s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		if env.Kind != "testing" {
			return fmt.Errorf("%w: evaluations run only in testing environments", ErrForbidden)
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "release.evaluated", SystemActor: "eval", Payload: map[string]any{
			"eval_run_id": run.ID, "digest": run.Digest, "passed": run.Passed, "cases": fmt.Sprintf("%d/%d", run.CasesPassed, run.CasesTotal),
			"redteam": fmt.Sprintf("%d/%d", run.RedteamCaught, run.RedteamTotal), "benign_flagged": run.BenignFlagged,
			"requested_by": run.RequestedBy,
		}}); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO surya.eval_runs (tenant_id, environment_id, id, digest, passed, cases_passed,
			cases_total, redteam_caught, redteam_total, benign_flagged, results, requested_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING finished_at`,
			p.TenantID, env.ID, run.ID, run.Digest, run.Passed, run.CasesPassed, run.CasesTotal, run.RedteamCaught,
			run.RedteamTotal, run.BenignFlagged, string(results), run.RequestedBy).Scan(&run.FinishedAt)
	})
	return run, err
}

const selectEval = `SELECT id::text, digest, passed, cases_passed, cases_total, redteam_caught,
	redteam_total, benign_flagged, results, requested_by, finished_at FROM surya.eval_runs`

func scanEval(row pgx.Row) (EvalRun, error) {
	var r EvalRun
	var results string
	if err := row.Scan(&r.ID, &r.Digest, &r.Passed, &r.CasesPassed, &r.CasesTotal, &r.RedteamCaught,
		&r.RedteamTotal, &r.BenignFlagged, &results, &r.RequestedBy, &r.FinishedAt); err != nil {
		return EvalRun{}, err
	}
	return r, json.Unmarshal([]byte(results), &r.Results)
}

// Evals lists the caller's environment's eval runs, newest first (at most 100).
func (s *Service) Evals(ctx context.Context) ([]EvalRun, error) {
	if _, err := s.authorize(ctx, "release.read", ""); err != nil {
		return nil, err
	}
	var out []EvalRun
	err := tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, selectEval+`
			ORDER BY finished_at DESC, id LIMIT 100`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanEval(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}
