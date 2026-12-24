package release_test

import (
	"context"
	"testing"

	"github.com/NagaRameshKB/surya/internal/release"
)

func (f *fixture) passEval(t *testing.T, digest, id string) {
	t.Helper()
	ctx := f.as("qa", "ci", "", "developer")
	if _, err := f.svc.RecordEval(ctx, release.EvalRun{
		ID: id, Digest: digest, Passed: true, CasesPassed: 2, CasesTotal: 2, RedteamCaught: 6, RedteamTotal: 6,
		Results: []release.EvalResult{{Name: "x", Kind: "regression", Passed: true}}, RequestedBy: "ci",
	}); err != nil {
		t.Fatal(err)
	}
}

// toProd moves digest dev -> qa (eval) -> prod (two approvals and, when it takes one, the security review) and returns the executed promotion.
func (f *fixture) toProd(t *testing.T, digest, evalID string) release.Promotion {
	t.Helper()
	pr, err := f.svc.Promote(f.as("qa", "rm", "mfa", "release_manager"), digest)
	if err != nil || pr.Status != "executed" {
		t.Fatalf("promote qa: %+v %v", pr, err)
	}
	f.passEval(t, digest, evalID)
	pr, err = f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), digest)
	if err != nil || pr.Status != "pending" || pr.Required != 2 {
		t.Fatalf("promote prod: %+v %v", pr, err)
	}
	if _, err := f.svc.Approve(f.as("prod", "rm", "mfa", "release_approver"), pr.ID); err == nil {
		t.Fatal("requester approved their own promotion")
	}
	if p, err := f.svc.Approve(f.as("prod", "ann", "mfa", "release_approver"), pr.ID); err != nil || p.Status != "pending" {
		t.Fatalf("first approval: %+v %v", p, err)
	}
	_, err = f.svc.Approve(f.as("prod", "ann", "mfa", "release_approver"), pr.ID)
	is(t, err, release.ErrConflict)
	_, err = f.svc.Approve(f.as("prod", "bob", "pwd", "release_approver"), pr.ID)
	is(t, err, release.ErrForbidden)
	if len(pr.ReviewAgents) > 0 {
		if p, err := f.svc.ApproveReview(f.as("prod", "sec", "mfa", "security_reviewer"), pr.ID); err != nil || p.Status != "pending" {
			t.Fatalf("security review: %+v %v", p, err)
		}
	}
	p, err := f.svc.Approve(f.as("prod", "bob", "mfa", "release_approver"), pr.ID)
	if err != nil || p.Status != "executed" || p.Release == nil || p.Release.Digest != digest {
		t.Fatalf("second approval: %+v %v", p, err)
	}
	return p
}

func TestPipelineDevTestingProdAndRollback(t *testing.T) {
	f := newFixture(t)
	d1 := f.ship(t, 1, "You are triage v1. Answer from metrics only.")
	if got := f.prompt(t, "dev"); got != "You are triage v1. Answer from metrics only." {
		t.Fatalf("dev prompt %q", got)
	}
	f.toProd(t, d1, "11111111-0000-4000-8000-000000000001")
	if got := f.prompt(t, "prod"); got != "You are triage v1. Answer from metrics only." {
		t.Fatalf("prod prompt %q", got)
	}
	d2 := f.ship(t, 2, "You are triage v2.")
	f.toProd(t, d2, "11111111-0000-4000-8000-000000000002")
	if got := f.prompt(t, "prod"); got != "You are triage v2." {
		t.Fatalf("prod prompt v2 %q", got)
	}
	_, err := f.svc.Rollback(f.as("prod", "rm", "pwd", "release_manager"), d1)
	is(t, err, release.ErrForbidden) // prod needs MFA
	rel, err := f.svc.Rollback(f.as("prod", "rm", "mfa", "release_manager"), d1)
	if err != nil || rel.Action != "rollback" || rel.Digest != d1 {
		t.Fatalf("rollback %+v %v", rel, err)
	}
	if got := f.prompt(t, "prod"); got != "You are triage v1. Answer from metrics only." {
		t.Fatalf("prompt after rollback %q", got)
	}
	_, err = f.svc.Rollback(f.as("prod", "rm", "mfa", "release_manager"), d1)
	is(t, err, release.ErrConflict)
	tool, err := f.svc.Tools.Lookup(f.as("prod", "x", "", "viewer"), "demo-ops/restart_service")
	if err != nil || !tool.Gated() {
		t.Fatalf("tool after rollback %+v %v", tool, err)
	}
	hist, err := f.svc.History(f.as("prod", "v", "", "viewer"))
	if err != nil || len(hist) != 3 || hist[0].Action != "rollback" || hist[2].Digest != d1 {
		t.Fatalf("prod history %+v %v", hist, err)
	}
	qa, err := f.svc.History(f.as("qa", "v", "", "viewer"))
	if err != nil || len(qa) != 2 || qa[0].Environment != f.envs["qa"] {
		t.Fatalf("qa history must hold only qa releases: %+v %v", qa, err)
	}
	proms, err := f.svc.Promotions(f.as("prod", "v", "", "viewer"))
	if err != nil || len(proms) != 2 || proms[0].Approvals != 2 {
		t.Fatalf("promotions %+v %v", proms, err)
	}
	evals, err := f.svc.Evals(f.as("qa", "v", "", "viewer"))
	if err != nil || len(evals) != 2 || !evals[0].Passed {
		t.Fatalf("evals %+v %v", evals, err)
	}
	var n int
	if err := f.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
		WHERE event_type IN ('release.deploy', 'release.promote', 'release.rollback')`).Scan(&n); err != nil || n != 7 {
		t.Fatalf("release audit records %d %v", n, err)
	}
}

func TestPromotionGates(t *testing.T) {
	f := newFixture(t)
	d1 := f.ship(t, 1, "")
	rm := f.as("qa", "rm", "mfa", "release_manager")
	_, err := f.svc.Promote(f.as("dev", "rm", "mfa", "release_manager"), d1)
	is(t, err, release.ErrGate) // dev has no promotion source
	_, err = f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), d1)
	is(t, err, release.ErrGate) // not released in qa
	if _, err := f.svc.Promote(rm, d1); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), d1)
	is(t, err, release.ErrGate) // no passing eval
	_, err = f.svc.Promote(f.as("qa", "dev1", "mfa", "developer"), d1)
	is(t, err, release.ErrForbidden)
	_, err = f.svc.Promote(f.as("qa", "rm", "mfa", "release_manager"), "sha256:"+sha(9)+sha(9)[:24])
	is(t, err, release.ErrGate)
	f.passEval(t, d1, "11111111-0000-4000-8000-000000000003")
	d2 := f.ship(t, 2, "v2")
	if _, err := f.svc.Promote(rm, d2); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), d1)
	is(t, err, release.ErrGate) // d1 no longer current in qa
	_, err = f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), d2)
	is(t, err, release.ErrGate) // eval was for d1, not d2
	if _, err := f.svc.RecordEval(f.as("qa", "ci", "", "developer"), release.EvalRun{
		ID: "11111111-0000-4000-8000-000000000005", Digest: d2, CasesTotal: 2, RedteamCaught: 5, RedteamTotal: 6,
		Results: []release.EvalResult{{Name: "x", Kind: "regression"}}, RequestedBy: "ci",
	}); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), d2)
	is(t, err, release.ErrGate) // a failed eval never opens the gate
	if _, err := f.svc.Rollback(f.as("qa", "rm", "mfa", "release_manager"), d1); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), d1)
	is(t, err, release.ErrGate) // d1's eval predates its re-release in qa: evaluate again
	_, err = f.svc.RecordEval(f.as("dev", "ci", "", "developer"), release.EvalRun{
		ID: "11111111-0000-4000-8000-000000000004", Digest: d2, Results: []release.EvalResult{},
	})
	is(t, err, release.ErrForbidden) // evaluations only in testing
	_, err = f.svc.Approve(f.as("prod", "ann", "mfa", "release_approver"), "not-a-uuid")
	is(t, err, release.ErrNotFound)
	_, err = f.svc.Approve(f.as("prod", "ann", "mfa", "release_approver"), "11111111-0000-4000-8000-000000000009")
	is(t, err, release.ErrNotFound)
}

// The last approval re-checks the source gate: a digest that is no longer current (or no
// longer evaluated) in the source never moves, however it stood when it was requested (L7).
func TestFinalApprovalRechecksTheGate(t *testing.T) {
	f := newFixture(t)
	d1 := f.ship(t, 1, "")
	rm := f.as("qa", "rm", "mfa", "release_manager")
	if _, err := f.svc.Promote(rm, d1); err != nil {
		t.Fatal(err)
	}
	f.passEval(t, d1, "11111111-0000-4000-8000-000000000006")
	pr, err := f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), d1)
	if err != nil || pr.Status != "pending" {
		t.Fatalf("%+v %v", pr, err)
	}
	if _, err := f.svc.Approve(f.as("prod", "ann", "mfa", "release_approver"), pr.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ApproveReview(f.as("prod", "sec", "mfa", "security_reviewer"), pr.ID); err != nil {
		t.Fatal(err)
	}
	d2 := f.ship(t, 2, "v2") // qa moves on before the last approval
	if _, err := f.svc.Promote(rm, d2); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Approve(f.as("prod", "bob", "mfa", "release_approver"), pr.ID)
	is(t, err, release.ErrGate)
	if hist, err := f.svc.History(f.as("prod", "v", "", "viewer")); err != nil || len(hist) != 0 {
		t.Fatalf("stale digest released: %+v %v", hist, err)
	}
}
