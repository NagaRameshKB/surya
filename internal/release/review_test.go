package release_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

func evalID(n int) string { return "22222222-0000-4000-8000-00000000000" + string("0123456789"[n]) }

// request ships files edited by edit and asks for them in prod.
func (f *fixture) request(t *testing.T, n int, edit func(map[string][]byte)) release.Promotion {
	t.Helper()
	fs := files(t, "")
	if edit != nil {
		edit(fs)
	}
	f.push(t, sha(n))
	acc, err := f.svc.Submit(context.Background(), f.tid, f.b.ID, "tok:"+sha(n), encode(t, sha(n), fs))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Promote(f.as("qa", "rm", "mfa", "release_manager"), acc.Digest); err != nil {
		t.Fatal(err)
	}
	f.passEval(t, acc.Digest, evalID(n))
	pr, err := f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), acc.Digest)
	if err != nil || pr.Status != "pending" {
		t.Fatalf("%+v %v", pr, err)
	}
	return pr
}

func (f *fixture) approve(t *testing.T, id string, who ...string) release.Promotion {
	t.Helper()
	var pr release.Promotion
	for _, w := range who {
		var err error
		if pr, err = f.svc.Approve(f.as("prod", w, "mfa", "release_approver"), id); err != nil {
			t.Fatal(err)
		}
	}
	return pr
}

func agentFile(from, to string) func(map[string][]byte) {
	return func(fs map[string][]byte) {
		fs["agents/triage.yaml"] = []byte(strings.Replace(string(fs["agents/triage.yaml"]), from, to, 1))
	}
}

func (f *fixture) review(t *testing.T, digest string) (agents.Review, error) {
	t.Helper()
	reg := &agents.Registry{DB: f.db.App, Keys: f.svc.Trusted}
	var r agents.Review
	ctx := f.as("prod", "v", "", "viewer")
	err := tenancy.WithTx(ctx, f.db.App, func(tx pgx.Tx) error {
		var err error
		r, err = reg.ReviewTx(ctx, tx, "triage", digest)
		return err
	})
	return r, err
}

// A release with an agent nobody reviewed waits for a security reviewer who is no part of it,
// however many release approvers agreed.
func TestProductionWaitsForSecurityReview(t *testing.T) {
	f := newFixture(t)
	pr := f.request(t, 1, nil)
	if !slices.Equal(pr.ReviewAgents, []string{"triage"}) || time.Until(pr.ExpiresAt) < 6*24*time.Hour {
		t.Fatalf("a first release does not wait for a review: %+v", pr)
	}
	if p := f.approve(t, pr.ID, "ann", "bob"); p.Status != "pending" || p.Approvals != 2 {
		t.Fatalf("released without a review: %+v", p)
	}
	for name, c := range map[string]struct {
		ctx  context.Context
		want error
	}{
		"requester":          {f.as("prod", "rm", "mfa", "security_reviewer"), release.ErrForbidden},
		"operator":           {f.as("prod", "core-ops-operator", "mfa", "security_reviewer"), release.ErrForbidden},
		"no MFA":             {f.as("prod", "sec", "pwd", "security_reviewer"), release.ErrForbidden},
		"tenant admin":       {f.as("prod", "adm", "mfa", "tenant_admin"), release.ErrForbidden},
		"from qa":            {f.as("qa", "sec", "mfa", "security_reviewer"), release.ErrNotFound},
		"a release approver": {f.as("prod", "ann", "mfa", "release_approver", "security_reviewer"), release.ErrConflict},
	} {
		if _, err := f.svc.ApproveReview(c.ctx, pr.ID); err == nil {
			t.Errorf("%s reviewed the release", name)
		} else {
			is(t, err, c.want)
		}
	}
	p, err := f.svc.ApproveReview(f.as("prod", "sec", "mfa", "security_reviewer"), pr.ID)
	if err != nil || p.Status != "executed" || p.ReviewedBy != "sec" {
		t.Fatalf("review: %+v %v", p, err)
	}
	if r, err := f.review(t, pr.Digest); err != nil || r.Outcome != agents.ReviewApproved || r.Reviewer != "sec" {
		t.Fatalf("stored review: %+v %v", r, err)
	}
	if _, err := f.svc.ApproveReview(f.as("prod", "sec", "mfa", "security_reviewer"), pr.ID); err == nil {
		t.Fatal("reviewed an executed promotion")
	}
}

func TestReviewerCannotAlsoApprove(t *testing.T) {
	f := newFixture(t)
	pr := f.request(t, 1, nil)
	both := f.as("prod", "sec", "mfa", "release_approver", "security_reviewer")
	if p, err := f.svc.ApproveReview(both, pr.ID); err != nil || p.Status != "pending" {
		t.Fatalf("%+v %v", p, err)
	}
	_, err := f.svc.ApproveReview(f.as("prod", "sec2", "mfa", "security_reviewer"), pr.ID)
	is(t, err, release.ErrConflict)
	_, err = f.svc.Approve(both, pr.ID)
	is(t, err, release.ErrConflict)
	if p := f.approve(t, pr.ID, "ann", "bob"); p.Status != "executed" {
		t.Fatalf("%+v", p)
	}
}

// A release that changes nothing of weight keeps the review it had, with its date; a year later,
// or once the stored review was edited, it does not.
func TestReviewIsCarriedOnAndExpires(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.svc.Now = func() time.Time { return now }
	pr := f.request(t, 1, nil)
	if _, err := f.svc.ApproveReview(f.as("prod", "sec", "mfa", "security_reviewer"), pr.ID); err != nil {
		t.Fatal(err)
	}
	f.approve(t, pr.ID, "ann", "bob")
	first, err := f.review(t, pr.Digest)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(48 * time.Hour)
	pr = f.request(t, 2, agentFile("max_tool_calls: 100", "max_tool_calls: 50"))
	if len(pr.ReviewAgents) != 0 {
		t.Fatalf("a lower limit takes a review: %+v", pr)
	}
	_, err = f.svc.ApproveReview(f.as("prod", "sec", "mfa", "security_reviewer"), pr.ID)
	is(t, err, release.ErrConflict)
	if p := f.approve(t, pr.ID, "ann", "bob"); p.Status != "executed" {
		t.Fatalf("%+v", p)
	}
	second, err := f.review(t, pr.Digest)
	if err != nil || second.Outcome != agents.ReviewCarried || second.Reviewer != "sec" || !second.ReviewedAt.Equal(first.ReviewedAt) {
		t.Fatalf("carried review: %+v %v", second, err)
	}
	// Raising the limit again is a change against what runs now.
	if pr = f.request(t, 3, nil); !slices.Equal(pr.ReviewAgents, []string{"triage"}) {
		t.Fatalf("a higher limit takes no review: %+v", pr)
	}
	now = first.ReviewedAt.AddDate(1, 0, 0)
	if pr = f.request(t, 4, agentFile("max_tool_calls: 100", "max_tool_calls: 50")); !slices.Equal(pr.ReviewAgents, []string{"triage"}) {
		t.Fatalf("a review of a year ago still counts: %+v", pr)
	}
	now = first.ReviewedAt.Add(72 * time.Hour)
	if _, err := f.db.Admin.Exec(context.Background(), `UPDATE surya.agent_reviews SET reviewed_at = reviewed_at + interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	if pr = f.request(t, 5, agentFile("max_tool_calls: 100", "max_tool_calls: 50")); !slices.Equal(pr.ReviewAgents, []string{"triage"}) {
		t.Fatalf("an edited review still counts: %+v", pr)
	}
}

// Whether a review is needed is worked out again at every decision, not remembered.
func TestReviewNeedIsWorkedOutAgain(t *testing.T) {
	f := newFixture(t)
	f.toProd(t, f.ship(t, 1, ""), evalID(1))
	pr := f.request(t, 2, agentFile("max_tool_calls: 100", "max_tool_calls: 90"))
	if len(pr.ReviewAgents) != 0 {
		t.Fatalf("%+v", pr)
	}
	if _, err := f.db.Admin.Exec(context.Background(), `DELETE FROM surya.agent_reviews`); err != nil {
		t.Fatal(err)
	}
	if p := f.approve(t, pr.ID, "ann", "bob"); p.Status != "pending" || !slices.Equal(p.ReviewAgents, []string{"triage"}) {
		t.Fatalf("released on a review that is gone: %+v", p)
	}
	list, err := f.svc.Promotions(f.as("prod", "v", "", "viewer"))
	if err != nil || !slices.Equal(list[0].ReviewAgents, []string{"triage"}) {
		t.Fatalf("%+v %v", list, err)
	}
}

// Taking oneself off the operators does not make one an independent reviewer of that release.
func TestFormerOperatorCannotReview(t *testing.T) {
	f := newFixture(t)
	f.toProd(t, f.ship(t, 1, ""), evalID(1))
	pr := f.request(t, 2, agentFile("[core-ops-operator]", "[someone-else]"))
	for _, op := range []string{"core-ops-operator", "someone-else"} {
		_, err := f.svc.ApproveReview(f.as("prod", op, "mfa", "security_reviewer"), pr.ID)
		is(t, err, release.ErrForbidden)
	}
}

func TestRejectEndsAPromotion(t *testing.T) {
	f := newFixture(t)
	for i, role := range []string{"security_reviewer", "release_approver"} {
		pr := f.request(t, i+1, func(fs map[string][]byte) { fs["prompts/triage.md"] = []byte(role) })
		who := f.as("prod", "sec", "mfa", role)
		_, err := f.svc.Reject(who, pr.ID, "  ")
		is(t, err, release.ErrInvalid)
		_, err = f.svc.Reject(who, pr.ID, strings.Repeat("x", 1001))
		is(t, err, release.ErrInvalid)
		for _, c := range []context.Context{f.as("prod", "rm", "mfa", role), f.as("prod", "sec", "pwd", role), f.as("prod", "dev", "mfa", "developer", "release_manager")} {
			_, err := f.svc.Reject(c, pr.ID, "no")
			is(t, err, release.ErrForbidden)
		}
		p, err := f.svc.Reject(who, pr.ID, "Purpose does not match the tools.")
		if err != nil || p.Status != "rejected" || p.RejectedBy != "sec" {
			t.Fatalf("%+v %v", p, err)
		}
		_, err = f.svc.Approve(f.as("prod", "ann", "mfa", "release_approver"), pr.ID)
		is(t, err, release.ErrConflict)
		list, err := f.svc.Promotions(f.as("prod", "v", "", "viewer"))
		if err != nil || list[0].Status != "rejected" || list[0].Reason != "Purpose does not match the tools." {
			t.Fatalf("%+v %v", list, err)
		}
	}
}

func TestReviewPage(t *testing.T) {
	f := newFixture(t)
	f.toProd(t, f.ship(t, 1, "Old words."), evalID(1))
	pr := f.request(t, 2, func(fs map[string][]byte) { fs["prompts/triage.md"] = []byte("New words.") })
	_, err := f.svc.Review(f.as("prod", "v", "", "viewer"), pr.ID)
	is(t, err, release.ErrForbidden)
	_, err = f.svc.Review(f.as("prod", "sec", "", "security_reviewer"), "nope")
	is(t, err, release.ErrNotFound)
	page, err := f.svc.Review(f.as("prod", "sec", "", "security_reviewer"), pr.ID)
	if err != nil || len(page.Agents) != 1 || page.Eval == nil || !page.Eval.Passed {
		t.Fatalf("%+v %v", page, err)
	}
	a := page.Agents[0]
	if a.Why != "changed" || a.Last == nil || a.Prompt != "New words." || len(a.Changes) != 1 || a.Changes[0].Before != "Old words." ||
		len(a.Tools) != 2 || !slices.Contains(a.Tools[1].Hosts, endpoint+"/mcp") || !a.Tools[1].RequiresHITL {
		t.Fatalf("%+v", a)
	}
	mux := http.NewServeMux()
	f.svc.Routes(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.ServeHTTP(w, r.WithContext(f.as("prod", "sec", "mfa", "security_reviewer")))
		})
	})
	path := "/v1/releases/promotions/" + pr.ID
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", path + "/review", "", 200},
		{"POST", path + "/reject", `{"reason":1}`, 400},
		{"POST", path + "/reject", `{"reason":""}`, 400},
		{"POST", path + "/review", "", 200},
		{"POST", path + "/reject", `{"reason":"Changed my mind."}`, 200}, // still pending: approvals are missing
		{"POST", path + "/reject", `{"reason":"Again."}`, 409},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(c.method, c.path, strings.NewReader(c.body)))
		if w.Code != c.want {
			t.Errorf("%s %s %s: %d %s", c.method, c.path, c.body, w.Code, w.Body)
		}
	}
}

// An agent that already runs in prod gets its review renewed without a release, by the same
// people who may review one, and only for what it runs from.
func TestRenewReview(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.svc.Now = func() time.Time { return now }
	d := f.ship(t, 1, "")
	f.toProd(t, d, evalID(1))
	sec := f.as("prod", "sec", "mfa", "security_reviewer")
	page := func(needed bool, why string) {
		t.Helper()
		p, err := f.svc.AgentReview(sec, "triage")
		if err != nil || p.Digest != d || p.Needed != needed || p.Why != why || p.Last == nil || len(p.Tools) != 2 {
			t.Fatalf("%+v %v", p, err)
		}
	}
	page(false, "")
	now = now.AddDate(1, 0, -20)
	page(true, "")
	now = now.AddDate(0, 0, 21)
	page(true, "expired")
	other := "sha256:" + strings.Repeat("0", 64)
	for name, c := range map[string]struct {
		ctx           context.Context
		agent, digest string
		want          error
	}{
		"operator":        {f.as("prod", "core-ops-operator", "mfa", "security_reviewer"), "triage", d, release.ErrForbidden},
		"no MFA":          {f.as("prod", "sec", "pwd", "security_reviewer"), "triage", d, release.ErrForbidden},
		"tenant admin":    {f.as("prod", "adm", "mfa", "tenant_admin"), "triage", d, release.ErrForbidden},
		"another release": {sec, "triage", other, release.ErrConflict},
		"unknown agent":   {sec, "nobody", d, release.ErrNotFound},
		"not production":  {f.as("qa", "sec", "mfa", "security_reviewer"), "triage", d, release.ErrConflict},
	} {
		if _, err := f.svc.RenewReview(c.ctx, c.agent, c.digest); err == nil {
			t.Errorf("%s renewed the review", name)
		} else {
			is(t, err, c.want)
		}
	}
	_, err := f.svc.AgentReview(f.as("prod", "v", "", "viewer"), "triage")
	is(t, err, release.ErrForbidden)
	r, err := f.svc.RenewReview(sec, "triage", d)
	if err != nil || r.ID == "" || r.Reviewer != "sec" || !r.Valid(now) {
		t.Fatalf("%+v %v", r, err)
	}
	page(false, "")
	if _, err := f.db.Admin.Exec(context.Background(), `DELETE FROM surya.agent_reviews`); err != nil {
		t.Fatal(err)
	}
	if p, err := f.svc.AgentReview(sec, "triage"); err != nil || !p.Needed || p.Why != "first" {
		t.Fatalf("%+v %v", p, err)
	}
}
