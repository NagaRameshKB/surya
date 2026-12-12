package release_test

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/release/github"
)

func TestWebhookRefusals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	body := []byte(`{"ref":"refs/heads/main","after":"` + sha(3) + `","repository":{"id":` + strconv.Itoa(repoID) + `}}`)
	good := release.Delivery{
		Tenant: f.tid, Binding: f.b.ID, Event: "push", ID: "10000000-0000-4000-8000-000000000001",
		Signature: github.Sign([]byte(secret), body), Body: body,
	}
	bad := func(edit func(*release.Delivery), want error) {
		t.Helper()
		d := good
		edit(&d)
		_, err := f.svc.Webhook(ctx, d)
		is(t, err, want)
	}
	bad(func(d *release.Delivery) {
		d.Signature = github.Sign([]byte("wrong secret wrong secret wrong!!"), body)
	}, release.ErrUnauthorized)
	bad(func(d *release.Delivery) { d.Body = append([]byte(" "), body...) }, release.ErrUnauthorized)
	bad(func(d *release.Delivery) { d.Signature = "" }, release.ErrUnauthorized)
	bad(func(d *release.Delivery) { d.Binding = "20000000-0000-4000-8000-000000000001" }, release.ErrUnauthorized)
	bad(func(d *release.Delivery) { d.Tenant = "20000000-0000-4000-8000-000000000001" }, release.ErrUnauthorized)
	bad(func(d *release.Delivery) { d.Tenant = "nope" }, release.ErrUnauthorized)
	bad(func(d *release.Delivery) { d.ID = "not-a-guid" }, release.ErrInvalid)
	bad(func(d *release.Delivery) {
		d.Body = []byte(`{"ref":"refs/tags/v1"}`)
		d.Signature = github.Sign([]byte(secret), d.Body)
	}, release.ErrInvalid)
	res, err := f.svc.Webhook(ctx, good)
	if err != nil || !res.Recorded || res.Commit != sha(3) {
		t.Fatalf("good delivery %+v %v", res, err)
	}
	_, err = f.svc.Webhook(ctx, good)
	is(t, err, release.ErrReplay)
	other := []byte(`{"ref":"refs/heads/feature","after":"` + sha(4) + `","repository":{"id":` + strconv.Itoa(repoID) + `}}`)
	res, err = f.svc.Webhook(ctx, release.Delivery{
		Tenant: f.tid, Binding: f.b.ID, Event: "push",
		ID: "10000000-0000-4000-8000-000000000002", Signature: github.Sign([]byte(secret), other), Body: other,
	})
	if err != nil || res.Recorded {
		t.Fatalf("other branch must not be recorded: %+v %v", res, err)
	}
	ping := []byte(`{"zen":"hi"}`)
	if res, err = f.svc.Webhook(ctx, release.Delivery{
		Tenant: f.tid, Binding: f.b.ID, Event: "ping",
		ID: "10000000-0000-4000-8000-000000000003", Signature: github.Sign([]byte(secret), ping), Body: ping,
	}); err != nil || res.Recorded {
		t.Fatalf("ping %+v %v", res, err)
	}
	f.env["SURYA_GH_SECRET"] = "short"
	bad(func(d *release.Delivery) { d.ID = "10000000-0000-4000-8000-000000000004" }, release.ErrUnauthorized)
	_, err = f.svc.Submit(ctx, f.tid, f.b.ID, "tok:"+sha(4), encode(t, sha(4), files(t, "")))
	is(t, err, release.ErrGate) // the other branch's commit was never recorded
}

func TestSubmitRefusals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.push(t, sha(5))
	raw := encode(t, sha(5), files(t, ""))
	for tok, want := range map[string]error{
		"bogus":                          release.ErrUnauthorized,
		"tok:" + sha(6):                  release.ErrUnauthorized, // token for another commit
		"tok:" + sha(5) + ":unprotected": release.ErrUnauthorized,
		"tok:" + sha(5) + ":otherwf":     release.ErrUnauthorized,
		"tok:" + sha(5) + ":pr":          release.ErrUnauthorized,
	} {
		_, err := f.svc.Submit(ctx, f.tid, f.b.ID, tok, raw)
		is(t, err, want)
	}
	_, err := f.svc.Submit(ctx, f.tid, "30000000-0000-4000-8000-000000000001", "tok:"+sha(5), raw)
	is(t, err, release.ErrUnauthorized)
	_, err = f.svc.Submit(ctx, f.tid, f.b.ID, "tok:"+sha(5), []byte(`{"format":"x"}`))
	is(t, err, release.ErrInvalid)
	_, err = f.svc.Submit(ctx, f.tid, f.b.ID, "tok:"+sha(7), encode(t, sha(7), files(t, "")))
	is(t, err, release.ErrGate) // no verified push webhook reported sha(7)
	for _, b := range []struct {
		id   int64
		pack string
	}{{repoID + 1, "domain-packs/core-ops-demo"}, {repoID, "domain-packs/other"}} {
		other, err := bundle.New(b.id, repo, sha(5), b.pack, files(t, ""))
		if err != nil {
			t.Fatal(err)
		}
		enc, _ := other.Encode()
		_, err = f.svc.Submit(ctx, f.tid, f.b.ID, "tok:"+sha(5), enc)
		is(t, err, release.ErrInvalid) // bundle of another repository or pack path
	}
	noOwners := files(t, "")
	delete(noOwners, "CODEOWNERS")
	_, err = f.svc.Submit(ctx, f.tid, f.b.ID, "tok:"+sha(5), encode(t, sha(5), noOwners))
	is(t, err, release.ErrInvalid)
	acc, err := f.svc.Submit(ctx, f.tid, f.b.ID, "tok:"+sha(5), raw)
	if err != nil || acc.Deployed == nil {
		t.Fatalf("accept %+v %v", acc, err)
	}
	again, err := f.svc.Submit(ctx, f.tid, f.b.ID, "tok:"+sha(5), raw)
	if err != nil || again.Digest != acc.Digest || again.Deployed != nil {
		t.Fatalf("idempotent retry %+v %v", again, err)
	}
	_, err = f.svc.Submit(ctx, f.tid, f.b.ID, "tok:"+sha(5), encode(t, sha(5), files(t, "changed")))
	is(t, err, release.ErrConflict) // a commit's bundle is immutable
	var rejected int
	if err := f.db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records
		WHERE event_type = 'release.bundle_rejected'`).Scan(&rejected); err != nil || rejected != 6 {
		t.Fatalf("rejections audited %d %v", rejected, err)
	}
}

func TestBindRules(t *testing.T) {
	f := newFixture(t)
	admin := f.as("dev", "admin", "mfa", "tenant_admin")
	in := release.Binding{
		RepositoryID: repoID, Repository: repo, Branch: "main", Workflow: ".github/workflows/release.yaml",
		WebhookSecretEnv: "SURYA_GH_SECRET", DeployEnv: "dev",
	}
	_, err := f.svc.Bind(admin, in)
	is(t, err, release.ErrConflict)
	for name, edit := range map[string]func(*release.Binding){
		"prod":        func(b *release.Binding) { b.DeployEnv = "prod" },
		"non-entry":   func(b *release.Binding) { b.DeployEnv = "qa" },
		"missing env": func(b *release.Binding) { b.DeployEnv = "nope" },
		"bad secret":  func(b *release.Binding) { b.Branch, b.WebhookSecretEnv = "x", "HOME" },
		"bad wf":      func(b *release.Binding) { b.Branch, b.Workflow = "y", "../evil.yaml" },
	} {
		b := in
		edit(&b)
		if _, err := f.svc.Bind(admin, b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	in.Branch = "release"
	_, err = f.svc.Bind(f.as("dev", "admin", "pwd", "tenant_admin"), in)
	is(t, err, release.ErrForbidden)
	_, err = f.svc.Bind(f.as("dev", "rm", "mfa", "release_manager"), in)
	is(t, err, release.ErrForbidden)
	list, err := f.svc.Bindings(f.as("qa", "v", "", "viewer"))
	if err != nil || len(list) != 1 || list[0].DeployEnv != "dev" {
		t.Fatalf("bindings %+v %v", list, err)
	}
}

func TestDisplayActor(t *testing.T) {
	for in, want := range map[string]string{
		"https://idp.example.com#alice": "alice", "surya://release#github": "surya://release#github", "bob": "bob",
	} {
		if got := release.DisplayActor(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	raw, _ := json.Marshal(release.Release{Actor: "https://idp.example.com#alice"})
	if strings.Contains(string(raw), "idp.example.com") || !strings.Contains(string(raw), `"actor":"alice"`) {
		t.Fatal(string(raw))
	}
}
