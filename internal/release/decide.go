package release

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Decisions on a pending promotion: a release approval, the security review, a rejection.

const selectPromotion = `SELECT p.id::text, p.environment_id::text, p.source_env::text, p.digest,
	coalesce(p.eval_run_id::text, ''), p.requested_by, p.status, p.expires_at, e.approvals_required,
	(SELECT count(*) FROM surya.promotion_approvals a WHERE a.promotion_id = p.id), p.review_agents,
	(SELECT coalesce(jsonb_agg(jsonb_build_object('reviewer', ok.reviewer, 'agents', ok.agents) ORDER BY ok.decided_at), '[]')
		FROM surya.promotion_reviews ok WHERE ok.promotion_id = p.id AND ok.decision = 'approved'),
	coalesce(no.reviewer, ''), coalesce(no.reason, '')
	FROM surya.promotions p JOIN surya.environments e ON e.tenant_id = p.tenant_id AND e.id = p.environment_id
	LEFT JOIN surya.promotion_reviews no ON no.promotion_id = p.id AND no.decision = 'rejected'`

func scanPromotion(row pgx.Row) (Promotion, error) {
	var p Promotion
	err := row.Scan(&p.ID, &p.Target, &p.Source, &p.Digest, &p.EvalRunID, &p.RequestedBy, &p.Status, &p.ExpiresAt,
		&p.Required, &p.Approvals, &p.ReviewAgents, &p.reviews, &p.RejectedBy, &p.Reason)
	p.ReviewedBy = p.reviewer()
	return p, err
}

func loadPromotion(ctx context.Context, tx pgx.Tx, id string) (Promotion, error) {
	if !uuidRE.MatchString(id) {
		return Promotion{}, ErrNotFound
	}
	pr, err := scanPromotion(tx.QueryRow(ctx, selectPromotion+` WHERE p.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Promotion{}, ErrNotFound
	}
	return pr, err
}

// decision authorizes the caller for one kind of decision and records it. rs is what the
// promotion changes for each agent.
type decision struct {
	authorize func(pr Promotion, rs []AgentReview) (tenancy.Principal, error)
	record    func(tx pgx.Tx, p tenancy.Principal, pr *Promotion) error
}

// decide makes one decision on the promotion id and, when nothing is missing any more, carries
// the promotion out in the same transaction.
func (s *Service) decide(ctx context.Context, id string, d decision) (Promotion, error) {
	if !uuidRE.MatchString(id) {
		return Promotion{}, ErrNotFound
	}
	var pr Promotion
	expired := false
	err := s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		// Lock first and read after: a decision made at the same moment is then counted.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM surya.promotions WHERE id = $1 FOR UPDATE`, id); err != nil {
			return err
		}
		var err error
		if pr, err = loadPromotion(ctx, tx, id); err != nil {
			return err
		}
		pack, err := s.open(ctx, tx, pr.Digest)
		if err != nil {
			return err
		}
		rs, err := s.reviews(ctx, tx, env, pack)
		if err != nil {
			return err
		}
		p, err := d.authorize(pr, rs)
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
		// What runs here may have changed since the promotion was requested, and a review may have
		// run out. A review given before covers only the agents that waited for one then.
		if now := needed(rs); !slices.Equal(now, pr.ReviewAgents) {
			pr.ReviewAgents = now
			pr.ReviewedBy = pr.reviewer()
			if _, err := tx.Exec(ctx, `UPDATE surya.promotions SET review_agents = $2 WHERE id = $1`, id, now); err != nil {
				return err
			}
		}
		if err := d.record(tx, p, &pr); err != nil {
			return err
		}
		if pr.Status != "pending" || pr.waits() {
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
		return s.execute(ctx, tx, env, &pr, rs)
	})
	if err == nil && expired {
		err = fmt.Errorf("%w: promotion expired", ErrConflict)
	}
	return pr, err
}

// Approve records the caller's approval of a pending promotion in their environment; the
// approval that reaches the environment's quorum executes it unless a security review is missing.
func (s *Service) Approve(ctx context.Context, id string) (Promotion, error) {
	return s.decide(ctx, id, decision{
		authorize: func(pr Promotion, _ []AgentReview) (tenancy.Principal, error) {
			return s.authorize(ctx, "release.approve", pr.RequestedBy)
		},
		record: func(tx pgx.Tx, p tenancy.Principal, pr *Promotion) error {
			if slices.ContainsFunc(pr.reviews, func(r agentsReviewed) bool { return r.Reviewer == p.Subject }) {
				return fmt.Errorf("%w: the security reviewer cannot also be a release approver of it", ErrConflict)
			}
			if _, err := audit.Append(ctx, tx, audit.Event{Type: "release.approved", Payload: map[string]any{
				"promotion_id": id, "digest": pr.Digest, "acr": p.ACR, "requested_by": pr.RequestedBy,
			}}); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO surya.promotion_approvals (tenant_id, environment_id, promotion_id, approver,
				approver_acr, requested_by) VALUES ($1, $2, $3, $4, $5, $6)`, p.TenantID, p.EnvironmentID, id, p.Subject, p.ACR, pr.RequestedBy)
			pr.Approvals++
			return taken(err, "already approved by this approver, or approver is the requester")
		},
	})
}

// ApproveReview records the security review of a pending promotion. The reviewer is neither the
// requester, nor an operator of one of its agents, nor one of its release approvers.
func (s *Service) ApproveReview(ctx context.Context, id string) (Promotion, error) {
	return s.decide(ctx, id, decision{
		authorize: func(pr Promotion, rs []AgentReview) (tenancy.Principal, error) {
			return s.authorize(ctx, "agent.review", pr.RequestedBy, allOperators(rs)...)
		},
		record: func(tx pgx.Tx, p tenancy.Principal, pr *Promotion) error {
			if len(pr.ReviewAgents) == 0 {
				return fmt.Errorf("%w: nothing in this promotion takes a security review", ErrConflict)
			}
			if len(pr.unreviewed()) == 0 {
				return fmt.Errorf("%w: already reviewed", ErrConflict)
			}
			var approved bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM surya.promotion_approvals WHERE promotion_id = $1 AND approver = $2)`,
				id, p.Subject).Scan(&approved); err != nil {
				return err
			}
			if approved {
				return fmt.Errorf("%w: a release approver of it cannot also be the security reviewer", ErrConflict)
			}
			pr.reviews = append(pr.reviews, agentsReviewed{Reviewer: p.Subject, Agents: pr.ReviewAgents})
			pr.ReviewedBy = pr.reviewer()
			return s.recordDecision(ctx, tx, p, *pr, "approved", "release.reviewed", "")
		},
	})
}

// Reject ends a pending promotion for the stated reason. A release approver or a security
// reviewer may do it.
func (s *Service) Reject(ctx context.Context, id, reason string) (Promotion, error) {
	reason = strings.TrimSpace(reason)
	if n := utf8.RuneCountInString(reason); n == 0 || n > 1000 {
		return Promotion{}, fmt.Errorf("%w: a rejection needs a reason of at most 1000 characters", ErrInvalid)
	}
	return s.decide(ctx, id, decision{
		authorize: func(pr Promotion, rs []AgentReview) (tenancy.Principal, error) {
			if p, err := s.authorize(ctx, "release.approve", pr.RequestedBy); err == nil {
				return p, nil
			}
			return s.authorize(ctx, "agent.review", pr.RequestedBy, allOperators(rs)...)
		},
		record: func(tx pgx.Tx, p tenancy.Principal, pr *Promotion) error {
			if err := s.recordDecision(ctx, tx, p, *pr, "rejected", "release.rejected", reason); err != nil {
				return err
			}
			pr.Status, pr.RejectedBy, pr.Reason = "rejected", p.Subject, reason
			_, err := tx.Exec(ctx, `UPDATE surya.promotions SET status = 'rejected' WHERE id = $1`, id)
			return err
		},
	})
}

func (s *Service) recordDecision(ctx context.Context, tx pgx.Tx, p tenancy.Principal, pr Promotion, what, event, reason string) error {
	if _, err := audit.Append(ctx, tx, audit.Event{Type: event, Payload: map[string]any{
		"promotion_id": pr.ID, "digest": pr.Digest, "acr": p.ACR, "requested_by": pr.RequestedBy,
		"agents": pr.ReviewAgents, "reason": reason,
	}}); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO surya.promotion_reviews (tenant_id, environment_id, promotion_id, decision,
		reviewer, reviewer_acr, requested_by, reason, agents) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		p.TenantID, p.EnvironmentID, pr.ID, what, p.Subject, p.ACR, pr.RequestedBy, reason, pr.ReviewAgents)
	return taken(err, "already rejected, or the reviewer is the requester")
}

// taken makes a unique or check violation a conflict with the given text.
func taken(err error, text string) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && (pe.Code == "23505" || pe.Code == "23514") {
		return fmt.Errorf("%w: %s", ErrConflict, text)
	}
	return err
}

func allOperators(rs []AgentReview) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.operators...)
	}
	return out
}
