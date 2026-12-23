package release

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Promotion is a request to move one digest along a promotion edge.
type Promotion struct {
	ID          string    `json:"id"`
	Target      string    `json:"environment_id"`
	Source      string    `json:"source_environment_id"`
	Digest      string    `json:"digest"`
	EvalRunID   string    `json:"eval_run_id,omitempty"`
	RequestedBy string    `json:"requested_by"`
	Status      string    `json:"status"`
	Approvals   int       `json:"approvals"`
	Required    int       `json:"approvals_required"`
	ExpiresAt   time.Time `json:"expires_at"`
	Release     *Release  `json:"release,omitempty"`
	// Affected are the agents of other packs that lose a tool with this promotion.
	Affected []Affected `json:"affected,omitempty"`
}

// sourceGate checks, in the source environment's own scope, that digest is its current
// release and (when required) that a passing eval run for digest finished after that release.
func (s *Service) sourceGate(ctx context.Context, src envmgr.Env, digest string, needEval bool) (string, error) {
	sctx, err := tenancy.InEnvironment(ctx, src.ID, src.Kind)
	if err != nil {
		return "", err
	}
	var evalID string
	err = tenancy.WithTx(sctx, s.DB, func(tx pgx.Tx) error {
		cur, err := current(sctx, tx, digest)
		if err != nil {
			return fmt.Errorf("%w: %s is not the current release of %s", ErrGate, digest, src.Name)
		}
		if !needEval {
			return nil
		}
		err = tx.QueryRow(sctx, `SELECT id::text FROM surya.eval_runs WHERE digest = $1 AND passed
			AND finished_at >= $2 ORDER BY finished_at DESC LIMIT 1`, digest, cur.ReleasedAt).Scan(&evalID)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: no passing eval run for %s in %s", ErrGate, digest, src.Name)
		}
		return err
	})
	return evalID, err
}

// Promote requests promotion of digest into the caller's environment along its promotion
// edge. With no approvals required it executes at once; otherwise it waits for approvals.
func (s *Service) Promote(ctx context.Context, digest string) (Promotion, error) {
	p, err := s.authorize(ctx, "release.promote", "")
	if err != nil {
		return Promotion{}, err
	}
	var target, src envmgr.Env
	err = tenancy.WithTx(ctx, s.DB, func(tx pgx.Tx) error {
		if target, err = envmgr.GetTx(ctx, tx, p.EnvironmentID); err != nil {
			return err
		}
		if target.PromoteFromID == "" {
			return fmt.Errorf("%w: %s has no promotion source", ErrGate, target.Name)
		}
		src, err = envmgr.GetTx(ctx, tx, target.PromoteFromID)
		return err
	})
	if err != nil {
		return Promotion{}, err
	}
	evalID, err := s.sourceGate(ctx, src, digest, target.EvalRequired)
	if err != nil {
		return Promotion{}, err
	}
	pr := Promotion{
		Target: target.ID, Source: src.ID, Digest: digest, EvalRunID: evalID, RequestedBy: p.Subject,
		Status: "pending", Required: target.ApprovalsRequired, ExpiresAt: s.now().Add(PromotionTTL).UTC(),
	}
	err = s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "release.promotion_requested", Payload: map[string]any{
			"digest": digest, "source": src.Name, "target": env.Name, "eval_run_id": evalID, "approvals_required": pr.Required,
		}}); err != nil {
			return err
		}
		var eval *string
		if evalID != "" {
			eval = &evalID
		}
		if err := tx.QueryRow(ctx, `INSERT INTO surya.promotions (tenant_id, environment_id, source_env, digest,
			eval_run_id, requested_by, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`,
			p.TenantID, env.ID, src.ID, digest, eval, p.Subject, pr.ExpiresAt).Scan(&pr.ID); err != nil {
			return err
		}
		pack, err := s.open(ctx, tx, digest)
		if err != nil {
			return err
		}
		if pr.Affected, err = s.affected(ctx, tx, pack); err != nil || pr.Required > 0 {
			return err
		}
		return s.execute(ctx, tx, env, &pr)
	})
	return pr, err
}

func (s *Service) execute(ctx context.Context, tx pgx.Tx, env envmgr.Env, pr *Promotion) error {
	rel, err := s.materialize(ctx, tx, env, pr.Digest, "promote", pr.ID)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE surya.promotions SET status = 'executed', executed_at = now() WHERE id = $1`, pr.ID); err != nil {
		return err
	}
	pr.Status, pr.Release = "executed", &rel
	return nil
}

// Approve records the caller's approval of a pending promotion in their environment; the
// approval that reaches the environment's quorum executes it in the same transaction.
func (s *Service) Approve(ctx context.Context, id string) (Promotion, error) {
	if !uuidRE.MatchString(id) {
		return Promotion{}, ErrNotFound
	}
	var pr Promotion
	expired := false
	err := s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		err := tx.QueryRow(ctx, `SELECT id::text, environment_id::text, source_env::text, digest,
			coalesce(eval_run_id::text, ''), requested_by, status, expires_at,
			(SELECT count(*) FROM surya.promotion_approvals a WHERE a.promotion_id = p.id)
			FROM surya.promotions p WHERE id = $1 FOR UPDATE`, id).Scan(&pr.ID, &pr.Target, &pr.Source, &pr.Digest,
			&pr.EvalRunID, &pr.RequestedBy, &pr.Status, &pr.ExpiresAt, &pr.Approvals)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		pr.Required = env.ApprovalsRequired
		p, err := s.authorize(ctx, "release.approve", pr.RequestedBy)
		if err != nil {
			return err
		}
		switch {
		case pr.Status != "pending":
			return fmt.Errorf("%w: promotion is %s", ErrConflict, pr.Status)
		case !s.now().Before(pr.ExpiresAt):
			expired, pr.Status = true, "expired"
			_, err := tx.Exec(ctx, `UPDATE surya.promotions SET status = 'expired' WHERE id = $1`, id)
			return err
		}
		if _, err := audit.Append(ctx, tx, audit.Event{Type: "release.approved", Payload: map[string]any{
			"promotion_id": id, "digest": pr.Digest, "acr": p.ACR, "requested_by": pr.RequestedBy,
		}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO surya.promotion_approvals (tenant_id, environment_id, promotion_id, approver,
			approver_acr, requested_by) VALUES ($1, $2, $3, $4, $5, $6)`, p.TenantID, env.ID, id, p.Subject, p.ACR, pr.RequestedBy)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && (pe.Code == "23505" || pe.Code == "23514") {
			return fmt.Errorf("%w: already approved by this approver, or approver is the requester", ErrConflict)
		} else if err != nil {
			return err
		}
		if pr.Approvals++; pr.Approvals < pr.Required {
			return nil
		}
		// The gate held when the promotion was requested; the source may have moved on since
		// (a new release or a rollback there). Check it again before the digest moves.
		src, err := envmgr.GetTx(ctx, tx, pr.Source)
		if err != nil {
			return err
		}
		if _, err := s.sourceGate(ctx, src, pr.Digest, env.EvalRequired); err != nil {
			return err
		}
		return s.execute(ctx, tx, env, &pr)
	})
	if err == nil && expired {
		err = fmt.Errorf("%w: promotion expired", ErrConflict)
	}
	return pr, err
}

// Rollback makes an earlier release of the caller's environment current again. The bundle
// is re-verified like any deploy; it already passed this environment's gate.
func (s *Service) Rollback(ctx context.Context, digest string) (Release, error) {
	if _, err := s.authorize(ctx, "release.rollback", ""); err != nil {
		return Release{}, err
	}
	var rel Release
	err := s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		var known bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM surya.release_history WHERE digest = $1)`,
			digest).Scan(&known); err != nil {
			return err
		}
		if !known {
			return fmt.Errorf("%w: %s was never released in %s", ErrNotFound, digest, env.Name)
		}
		if _, err := current(ctx, tx, digest); err == nil {
			return fmt.Errorf("%w: %s is already current", ErrConflict, digest)
		}
		var err error
		rel, err = s.materialize(ctx, tx, env, digest, "rollback", "")
		return err
	})
	return rel, err
}
