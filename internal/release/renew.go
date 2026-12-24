package release

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/envmgr"
	agentreg "github.com/NagaRameshKB/surya/internal/registry/agents"
)

// Renewing the security review of an agent that already runs in production, without a release:
// once a year, or because it ran there before reviews existed.

// LiveReview is the review page of an agent as it runs now.
type LiveReview struct {
	AgentReview
	Digest string `json:"digest"` // the bundle it runs from; a renewal names it
}

// AgentReview returns the review page of agent name in the caller's production environment.
func (s *Service) AgentReview(ctx context.Context, name string) (LiveReview, error) {
	if _, err := s.authorize(ctx, "release.review", ""); err != nil {
		return LiveReview{}, err
	}
	var out LiveReview
	err := s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		var err error
		out, err = s.live(ctx, tx, env, name)
		return err
	})
	return out, err
}

// RenewReview records that the caller reviewed agent name as it runs from digest. The policy
// refuses the agent's operators.
func (s *Service) RenewReview(ctx context.Context, name, digest string) (agentreg.Review, error) {
	var out agentreg.Review
	err := s.inEnv(ctx, func(tx pgx.Tx, env envmgr.Env) error {
		// Without the role a caller learns nothing about which agents exist.
		if _, err := s.authorize(ctx, "agent.review", ""); err != nil {
			return err
		}
		// The lock keeps a release from replacing the agent between the check and the record.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM surya.agent_registry WHERE name = $1 FOR UPDATE`, name); err != nil {
			return err
		}
		l, err := s.live(ctx, tx, env, name)
		if err != nil {
			return err
		}
		p, err := s.authorize(ctx, "agent.review", "", l.operators...)
		if err != nil {
			return err
		}
		if l.Digest != digest {
			return fmt.Errorf("%w: the agent now runs from another release; look at it again", ErrConflict)
		}
		out = agentreg.Review{Agent: name, BundleDigest: digest, Outcome: agentreg.ReviewApproved, Reviewer: p.Subject, ReviewedAt: s.now()}
		out, err = s.registry().RecordReviewTx(ctx, tx, out, s.KeyID, s.Key)
		return err
	})
	return out, err
}

func (s *Service) registry() *agentreg.Registry {
	return &agentreg.Registry{DB: s.DB, Keys: s.Trusted}
}

// live describes agent name from the bundle it runs from.
func (s *Service) live(ctx context.Context, tx pgx.Tx, env envmgr.Env, name string) (LiveReview, error) {
	if env.Kind != "prod" {
		return LiveReview{}, fmt.Errorf("%w: only production agents have a security review", ErrConflict)
	}
	records, err := s.registry().ListTx(ctx, tx)
	if err != nil {
		return LiveReview{}, err
	}
	for _, a := range records {
		if a.Name != name || !a.Verified || !a.Active {
			continue
		}
		pack, err := s.open(ctx, tx, a.BundleDigest)
		if err != nil {
			return LiveReview{}, err
		}
		own, err := parseTools(pack.Pack)
		if err != nil {
			return LiveReview{}, err
		}
		r, err := s.describe(ctx, tx, pack, name, own)
		if err != nil {
			return LiveReview{}, err
		}
		last, err := s.registry().ReviewTx(ctx, tx, name, a.BundleDigest)
		switch {
		case err == nil:
			r.Last, r.Needed, r.Why = &last, last.Due(s.now()), ""
			if !last.Valid(s.now()) {
				r.Why = "expired"
			}
		case !errors.Is(err, agentreg.ErrNotFound):
			return LiveReview{}, err
		}
		return LiveReview{AgentReview: r, Digest: a.BundleDigest}, nil
	}
	return LiveReview{}, ErrNotFound
}
