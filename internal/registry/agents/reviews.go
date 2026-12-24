package agents

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// How an agent's state in a release got its review.
const (
	ReviewApproved = "approved" // a security reviewer decided on this release
	ReviewCarried  = "carried"  // the release changed nothing that takes a review
)

const reviewSigningKind = "agent-review"

// Review is the security review behind an agent as released in one bundle.
type Review struct {
	ID           string    `json:"id"`
	Agent        string    `json:"agent"`
	BundleDigest string    `json:"digest"`
	Outcome      string    `json:"outcome"`
	Reviewer     string    `json:"reviewer"`
	ReviewedAt   time.Time `json:"reviewed_at"` // of the review itself, also when it was carried on
}

// reviewYears is how long a review lasts (design decision D3), reviewWarning how long before its
// end the owner is warned.
const (
	reviewYears   = 1
	reviewWarning = 30 * 24 * time.Hour
)

// Expires is when the review stops counting.
func (r Review) Expires() time.Time { return r.ReviewedAt.AddDate(reviewYears, 0, 0) }

// Valid reports whether the review still counts at now.
func (r Review) Valid(now time.Time) bool { return now.Before(r.Expires()) }

// Due reports whether it is time to renew the review.
func (r Review) Due(now time.Time) bool { return !now.Before(r.Expires().Add(-reviewWarning)) }

func (r Review) signed(p tenancy.Principal) []byte {
	return []byte(strings.Join([]string{
		p.TenantID, p.EnvironmentID, r.ID, r.Agent, r.BundleDigest, r.Outcome, r.Reviewer,
		r.ReviewedAt.UTC().Format(time.RFC3339Nano),
	}, "\n"))
}

// RecordReviewTx signs r, stores it in the caller's environment and returns it with its id. tx must come from tenancy.WithTx.
func (reg *Registry) RecordReviewTx(ctx context.Context, tx pgx.Tx, r Review, keyID string, key signing.PrivateKey) (Review, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Review{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&r.ID); err != nil {
		return Review{}, err
	}
	r.ReviewedAt = r.ReviewedAt.UTC().Truncate(time.Microsecond) // as PostgreSQL keeps it
	sig := key.Sign(reviewSigningKind, r.signed(p))
	if err := reg.Keys.Verify(keyID, reviewSigningKind, r.signed(p), sig); err != nil {
		return Review{}, err
	}
	if _, err := audit.Append(ctx, tx, audit.Event{Type: "agent.reviewed", Payload: map[string]any{
		"review_id": r.ID, "agent": r.Agent, "digest": r.BundleDigest, "outcome": r.Outcome, "reviewer": r.Reviewer,
		"reviewed_at": r.ReviewedAt.Format(time.RFC3339Nano),
	}}); err != nil {
		return Review{}, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO surya.agent_reviews (tenant_id, environment_id, id, agent, bundle_digest, outcome,
		reviewer, reviewed_at, key_id, signature) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		p.TenantID, p.EnvironmentID, r.ID, r.Agent, r.BundleDigest, r.Outcome, r.Reviewer, r.ReviewedAt, keyID, sig)
	return r, err
}

// ReviewTx returns the latest review behind agent as released in the bundle digest, or
// ErrNotFound. A row that does not verify is no review.
func (reg *Registry) ReviewTx(ctx context.Context, tx pgx.Tx, agent, digest string) (Review, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return Review{}, err
	}
	var r Review
	var keyID string
	var sig []byte
	err = tx.QueryRow(ctx, `SELECT id::text, agent, bundle_digest, outcome, reviewer, reviewed_at, key_id, signature
		FROM surya.agent_reviews WHERE agent = $1 AND bundle_digest = $2 ORDER BY reviewed_at DESC, id LIMIT 1`,
		agent, digest).Scan(&r.ID, &r.Agent, &r.BundleDigest, &r.Outcome, &r.Reviewer, &r.ReviewedAt, &keyID, &sig)
	if errors.Is(err, pgx.ErrNoRows) {
		return Review{}, ErrNotFound
	} else if err != nil {
		return Review{}, err
	}
	if reg.Keys.Verify(keyID, reviewSigningKind, r.signed(p), sig) != nil {
		return Review{}, ErrNotFound
	}
	return r, nil
}
