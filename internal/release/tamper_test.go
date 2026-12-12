package release_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/release/github"
)

func TestTamperedBundleNeverMaterializes(t *testing.T) {
	f := newFixture(t)
	d1 := f.ship(t, 1, "v1")
	d2 := f.ship(t, 2, "v2")
	ctx := context.Background()
	// A database-level edit (bypassing the app role) swaps one byte of the stored bundle.
	if _, err := f.db.Admin.Exec(ctx, `UPDATE surya.release_bundles SET content = overlay(content placing 'X' from 200 for 1)
		WHERE digest = $1`, d1); err != nil {
		t.Fatal(err)
	}
	_, err := f.svc.Rollback(f.as("dev", "rm", "mfa", "release_manager"), d1)
	is(t, err, release.ErrVerify)
	if got := f.prompt(t, "dev"); got != "v2" {
		t.Fatalf("dev must keep v2, got %q", got)
	}
	_, err = f.svc.Promote(f.as("qa", "rm", "mfa", "release_manager"), d2)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'release.verify_failed'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("verify_failed audited %d %v", n, err)
	}
	// Signature by an untrusted key.
	if _, err := f.db.Admin.Exec(ctx, `UPDATE surya.release_bundles SET key_id = 'other' WHERE digest = $1`, d2); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Rollback(f.as("dev", "rm", "mfa", "release_manager"), d2)
	is(t, err, release.ErrConflict) // d2 is current in dev: nothing to roll back
	_, err = f.svc.Promote(f.as("prod", "rm", "mfa", "release_manager"), d2)
	is(t, err, release.ErrGate) // no eval; and even with one, open() would refuse
	f.ship(t, 3, "v3")
	_, err = f.svc.Rollback(f.as("dev", "rm", "mfa", "release_manager"), d2)
	is(t, err, release.ErrVerify) // intact bytes, but signed under an untrusted key id
	if got := f.prompt(t, "dev"); got != "v3" {
		t.Fatalf("dev must keep v3, got %q", got)
	}
}

func TestEndpointAllowlistAndExpiry(t *testing.T) {
	f := newFixture(t)
	d1 := f.ship(t, 1, "")
	m := &envmgr.Manager{DB: f.db.App, Authz: f.svc.Authz}
	admin := f.as("dev", "admin", "mfa", "tenant_admin")
	if _, _, err := m.Apply(admin, []byte(`{"apiVersion":"surya.dev/v1","kind":"Environment","name":"qa",
		"environment_kind":"testing","promote_from":"dev","mcp_endpoints":["https://other.internal"]}`)); err != nil {
		t.Fatal(err)
	}
	_, err := f.svc.Promote(f.as("qa", "rm", "mfa", "release_manager"), d1)
	is(t, err, release.ErrGate)
	if _, _, err := m.Apply(admin, []byte(`{"apiVersion":"surya.dev/v1","kind":"Environment","name":"qa",
		"environment_kind":"testing","promote_from":"dev","mcp_endpoints":["`+endpoint+`"],
		"gate":{"approvals_required":1}}`)); err != nil {
		t.Fatal(err)
	}
	pr, err := f.svc.Promote(f.as("qa", "rm", "mfa", "release_manager"), d1)
	if err != nil || pr.Status != "pending" {
		t.Fatalf("%+v %v", pr, err)
	}
	f.svc.Now = func() time.Time { return time.Now().Add(release.PromotionTTL + time.Minute) }
	p, err := f.svc.Approve(f.as("qa", "ann", "", "release_approver"), pr.ID)
	if p.Status != "expired" {
		t.Fatalf("status %q", p.Status)
	}
	is(t, err, release.ErrConflict)
	_, err = f.svc.Approve(f.as("qa", "bob", "", "release_approver"), pr.ID)
	is(t, err, release.ErrConflict)
}

func TestHTTP(t *testing.T) {
	f := newFixture(t)
	mux := http.NewServeMux()
	var as context.Context
	f.svc.Routes(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(as)) })
	})
	do := func(method, path string, body []byte, hdr map[string]string) (int, map[string]any) {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	push := []byte(`{"ref":"refs/heads/main","after":"` + sha(1) + `","repository":{"id":4242}}`)
	hook := "/v1/github/webhooks/" + f.tid + "/" + f.b.ID
	hdr := map[string]string{
		"X-GitHub-Event": "push", "X-GitHub-Delivery": "40000000-0000-4000-8000-000000000001",
		"X-Hub-Signature-256": github.Sign([]byte(secret), push),
	}
	if c, _ := do("POST", hook, push, hdr); c != 202 {
		t.Fatalf("webhook %d", c)
	}
	if c, _ := do("POST", hook, push, hdr); c != 409 {
		t.Fatalf("replay %d", c)
	}
	hdr["X-Hub-Signature-256"] = "sha256=00"
	if c, _ := do("POST", "/v1/github/webhooks/"+f.tid+"/"+f.envs["dev"], push, hdr); c != 401 {
		t.Fatalf("unknown binding %d", c)
	}
	up := "/v1/github/bundles/" + f.tid + "/" + f.b.ID
	raw := encode(t, sha(1), files(t, ""))
	if c, _ := do("POST", up, raw, nil); c != 401 {
		t.Fatalf("no token %d", c)
	}
	c, out := do("POST", up, raw, map[string]string{"Authorization": "Bearer tok:" + sha(1)})
	if c != 201 {
		t.Fatalf("upload %d %v", c, out)
	}
	digest, _ := out["digest"].(string)
	as = f.as("qa", "rm", "mfa", "release_manager")
	if c, out := do("POST", "/v1/releases/promotions", []byte(`{"digest":"`+digest+`"}`), nil); c != 200 || out["status"] != "executed" {
		t.Fatalf("promote %d %v", c, out)
	}
	if c, _ := do("POST", "/v1/releases/promotions", []byte(`{"digest":"nope"}`), nil); c != 400 {
		t.Fatalf("bad digest %d", c)
	}
	if c, _ := do("POST", "/v1/releases/rollback", []byte(`{"digest":"`+digest+`"}`), nil); c != 409 {
		t.Fatalf("rollback to current %d", c)
	}
	for _, p := range []string{"/v1/releases", "/v1/releases/promotions", "/v1/github/bindings"} {
		if c, _ := do("GET", p, nil, nil); c != 200 {
			t.Fatalf("GET %s %d", p, c)
		}
	}
	if c, _ := do("POST", "/v1/releases/promotions/"+f.b.ID+"/approve", nil, nil); c != 403 && c != 404 {
		t.Fatalf("approve as release manager %d", c)
	}
	as = f.as("dev", "admin", "pwd", "tenant_admin")
	if c, _ := do("POST", "/v1/github/bindings", []byte(`{"repository_id":1,"repository":"a/b","branch":"x",
		"workflow":".github/workflows/r.yaml","webhook_secret_env":"SURYA_X","deploy_environment":"dev"}`), nil); c != 403 {
		t.Fatalf("bind without MFA %d", c)
	}
	if c, _ := do("POST", "/v1/github/bindings", []byte(`{`), nil); c != 400 {
		t.Fatalf("bad bind body %d", c)
	}
}
