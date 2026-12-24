package agents_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// A review is found for exactly the agent, bundle and environment it was given for, the latest
// one wins, and an edited row is no review.
func TestReviews(t *testing.T) {
	f := setup(t)
	s := f.logins(t)
	d1, d2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	day := time.Date(2026, 12, 1, 10, 0, 0, 123456789, time.FixedZone("x", 3600))
	ctx := f.who("prod", "sec", "mfa", "security_reviewer")
	put := func(r agents.Review, keyID string, key signing.PrivateKey) error {
		return tenancy.WithTx(ctx, f.reg.DB, func(tx pgx.Tx) error {
			_, err := f.reg.RecordReviewTx(ctx, tx, r, keyID, key)
			return err
		})
	}
	get := func(ctx context.Context, agent, digest string) (r agents.Review, err error) {
		err = tenancy.WithTx(ctx, f.reg.DB, func(tx pgx.Tx) error {
			r, err = f.reg.ReviewTx(ctx, tx, agent, digest)
			return err
		})
		return r, err
	}
	for i, who := range []string{"sec", "later"} {
		if err := put(agents.Review{Agent: "a", BundleDigest: d1, Outcome: agents.ReviewApproved, Reviewer: who, ReviewedAt: day.AddDate(0, i, 0)}, s.KeyID, s.Key); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := get(ctx, "a", d1); err != nil || r.Reviewer != "later" || !r.ReviewedAt.Equal(day.AddDate(0, 1, 0).Truncate(time.Microsecond)) {
		t.Fatalf("%+v %v", r, err)
	}
	for name, c := range map[string]struct {
		ctx           context.Context
		agent, digest string
	}{
		"another agent":       {ctx, "b", d1},
		"another bundle":      {ctx, "a", d2},
		"another environment": {f.who("dev", "sec", "mfa", "security_reviewer"), "a", d1},
	} {
		if _, err := get(c.ctx, c.agent, c.digest); !errors.Is(err, agents.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other, err := signing.GenerateKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if err := put(agents.Review{Agent: "b", BundleDigest: d1, Outcome: agents.ReviewApproved, Reviewer: "x", ReviewedAt: day}, s.KeyID, other); err == nil {
		t.Error("stored a review that nobody can verify")
	}
	f.sql(t, `UPDATE surya.agent_reviews SET reviewer = 'mallory'`)
	if _, err := get(ctx, "a", d1); !errors.Is(err, agents.ErrNotFound) {
		t.Errorf("an edited review counts: %v", err)
	}
}

// In prod the resolver says whether a review of what the agent runs from is in force; elsewhere
// nobody asks. The end counts from the review, also while the agent is cached.
func TestResolverReportsMissingReview(t *testing.T) {
	f := setup(t)
	s := f.logins(t)
	for _, env := range []string{"dev", "prod"} {
		f.must(t, env, record)
	}
	r, now := f.resolver("required")
	agent := func(env string) context.Context { return f.who(env, "svc", "", "agent_client") }
	if _, err := s.Bind(f.who("dev", "ann", "", "tenant_admin"), "refunds", "", "svc"); err != nil {
		t.Fatal(err)
	}
	l, err := s.Bind(f.who("prod", "ann", "mfa", "tenant_admin"), "refunds", "", "svc")
	if err != nil {
		t.Fatal(err)
	}
	sec := f.who("prod", "sec", "mfa", "security_reviewer")
	if _, err := s.Confirm(sec, "refunds", l.ID); err != nil {
		t.Fatal(err)
	}
	check := func(name, env string, want bool) {
		t.Helper()
		if a, err := r.Lookup(agent(env)); err != nil || a.Name != "refunds" || a.Unreviewed != want {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
	review := func(digest string, at time.Time) {
		t.Helper()
		if err := tenancy.WithTx(sec, f.reg.DB, func(tx pgx.Tx) error {
			_, err := f.reg.RecordReviewTx(sec, tx, agents.Review{
				Agent: "refunds", BundleDigest: digest, Outcome: agents.ReviewApproved, Reviewer: "sec", ReviewedAt: at,
			}, s.KeyID, s.Key)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		*now = now.Add(agents.ResolveTTL)
	}
	check("dev", "dev", false)
	check("never reviewed", "prod", true)
	review("sha256:"+strings.Repeat("9", 64), *now)
	check("another bundle was reviewed", "prod", true)
	review(src.BundleDigest, now.AddDate(-1, 0, 0).Add(time.Minute))
	check("reviewed", "prod", false)
	*now = now.Add(45 * time.Second)
	check("read again", "prod", false)
	*now = now.Add(6 * time.Second)
	check("ended while cached", "prod", true)
}
