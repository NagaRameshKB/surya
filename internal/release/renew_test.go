package release_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/release"
)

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
