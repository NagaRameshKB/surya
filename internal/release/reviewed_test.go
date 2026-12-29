package release_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// withHelper adds a second agent, helper, to the reference pack.
func withHelper(fs map[string][]byte) {
	fs["pack.yaml"] = []byte(strings.Replace(string(fs["pack.yaml"]), "  - agents/triage.yaml\n", "  - agents/triage.yaml\n  - agents/helper.yaml\n", 1))
	doc := strings.Replace(string(fs["agents/triage.yaml"]), "name: triage", "name: helper", 1)
	fs["agents/helper.yaml"] = []byte(strings.Replace(doc, "prompts/triage.md", "prompts/helper.md", 1))
	fs["prompts/helper.md"] = []byte("Help.")
}

// A security review covers the agents that waited for one when it was given. An agent whose own
// yearly review runs out before the promotion is carried out needs a review of its own.
func TestReviewCoversOnlyTheAgentsItWasGivenFor(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.svc.Now = func() time.Time { return now }
	review := func(who, id string) (release.Promotion, error) {
		return f.svc.ApproveReview(f.as("prod", who, "mfa", "security_reviewer"), id)
	}
	first := f.request(t, 1, withHelper)
	if _, err := review("sec", first.ID); err != nil {
		t.Fatal(err)
	}
	f.approve(t, first.ID, "ann", "bob")
	start := now

	now = start.AddDate(1, 0, -3)
	pr := f.request(t, 2, func(fs map[string][]byte) { withHelper(fs); fs["prompts/triage.md"] = []byte("New words.") })
	if !slices.Equal(pr.ReviewAgents, []string{"triage"}) {
		t.Fatalf("setup: %+v", pr)
	}
	if p, err := review("sec2", pr.ID); err != nil || p.ReviewedBy != "sec2" {
		t.Fatalf("%+v %v", p, err)
	}
	_, err := review("sec3", pr.ID)
	is(t, err, release.ErrConflict) // nothing waits any more

	now = start.AddDate(1, 0, 1) // helper's review has run out
	p := f.approve(t, pr.ID, "ann", "bob")
	if p.Status != "pending" || p.ReviewedBy != "" || !slices.Equal(p.ReviewAgents, []string{"helper", "triage"}) {
		t.Fatalf("carried out on a review of another agent: %+v", p)
	}
	list, err := f.svc.Promotions(f.as("prod", "v", "", "viewer"))
	if err != nil || list[0].ReviewedBy != "" {
		t.Fatalf("shown as reviewed: %+v %v", list, err)
	}
	// An earlier reviewer of this promotion is still no release approver of it.
	_, err = f.svc.Approve(f.as("prod", "sec2", "mfa", "release_approver"), pr.ID)
	is(t, err, release.ErrConflict)
	if p, err = review("sec3", pr.ID); err != nil || p.Status != "executed" || p.ReviewedBy != "sec3" {
		t.Fatalf("%+v %v", p, err)
	}
	ctx := f.as("prod", "v", "", "viewer")
	var r agents.Review
	err = tenancy.WithTx(ctx, f.db.App, func(tx pgx.Tx) (err error) {
		r, err = (&agents.Registry{DB: f.db.App, Keys: f.svc.Trusted}).ReviewTx(ctx, tx, "helper", pr.Digest)
		return err
	})
	if err != nil || r.Outcome != agents.ReviewApproved || r.Reviewer != "sec3" {
		t.Fatalf("helper's review: %+v %v", r, err)
	}
}
