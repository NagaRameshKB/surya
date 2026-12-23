package envmgr_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

func with(doc, setting string) string {
	return strings.Replace(doc, `"promote_from"`, `"agent_registration":"`+setting+`","promote_from"`, 1)
}

func TestRegistrationDefaultsAndTightening(t *testing.T) {
	m, _, tid, envs := setup(t)
	admin := ctxFor(tid, envs["dev"], "dev", "mfa", "tenant_admin")
	apply := func(doc string) (string, error) {
		e, _, err := m.Apply(admin, []byte(doc))
		return e.AgentRegistration, err
	}
	const d2 = `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"d2","environment_kind":"dev"}`
	if got, err := apply(d2); err != nil || got != "report" {
		t.Fatalf("new dev: %q %v", got, err)
	}
	if got, err := apply(testingDoc); err != nil || got != "required" {
		t.Fatalf("new testing: %q %v", got, err)
	}
	if _, err := apply(with(prodDoc, "report")); !errors.Is(err, envmgr.ErrInvalid) {
		t.Fatalf("new prod open to unregistered agents: %v", err)
	}
	if got, err := apply(prodDoc); err != nil || got != "required" {
		t.Fatalf("new prod: %q %v", got, err)
	}
	if _, err := apply(with(testingDoc, "report")); !errors.Is(err, envmgr.ErrInvalid) {
		t.Fatalf("one admin opened the environment: %v", err)
	}
	if _, err := apply(with(testingDoc, "off")); !errors.Is(err, envmgr.ErrInvalid) {
		t.Fatalf("off: %v", err)
	}
	closed := strings.Replace(d2, `"name"`, `"agent_registration":"required","name"`, 1)
	if got, err := apply(closed); err != nil || got != "required" {
		t.Fatalf("closing: %q %v", got, err)
	}
	if got, err := apply(d2); err != nil || got != "required" {
		t.Fatalf("a document without the setting reopened it: %q %v", got, err)
	}
	p := &envmgr.Profiles{DB: m.DB}
	if got, err := p.Registration(admin, tid, envs["dev"]); err != nil || got != "report" {
		t.Fatalf("existing environment: %q %v", got, err)
	}
}

func TestOpenNeedsTwoAdmins(t *testing.T) {
	m, db, tid, envs := setup(t)
	as := func(sub, acr, role string) context.Context {
		return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
			Issuer: "https://idp.test", Subject: sub, TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev", Roles: []string{role}, ACR: acr,
		})
	}
	ann, bob := as("ann", "mfa", "tenant_admin"), as("bob", "mfa", "tenant_admin")
	for _, d := range []string{testingDoc, prodDoc} {
		if _, _, err := m.Apply(ann, []byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		ctx  context.Context
		env  string
		want error
	}{
		"prod":         {ann, "prod", envmgr.ErrForbidden},
		"no MFA":       {as("ann", "pwd", "tenant_admin"), "qa", envmgr.ErrForbidden},
		"developer":    {as("dev", "mfa", "developer"), "qa", envmgr.ErrForbidden},
		"already open": {ann, "dev", envmgr.ErrInvalid},
		"unknown":      {ann, "nope", envmgr.ErrNotFound},
		"no caller":    {context.Background(), "qa", tenancy.ErrNoPrincipal},
	} {
		if _, err := m.Open(c.ctx, c.env); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	setting := func() (s string) {
		_ = db.Admin.QueryRow(context.Background(), `SELECT agent_registration FROM surya.environments WHERE name = 'qa'`).Scan(&s)
		return s
	}
	step := func(who string, ctx context.Context, opened bool, wantErr error) {
		t.Helper()
		if got, err := m.Open(ctx, "qa"); got != opened || !errors.Is(err, wantErr) {
			t.Fatalf("%s: %v %v", who, got, err)
		}
	}
	step("first admin", ann, false, nil)
	step("same admin again", ann, false, envmgr.ErrForbidden)
	if _, err := db.Admin.Exec(context.Background(), `UPDATE surya.environments SET loosen_requested_at = now() - interval '2 hours' WHERE name = 'qa'`); err != nil {
		t.Fatal(err)
	}
	step("second admin, request expired", bob, false, nil)
	if setting() != "required" {
		t.Fatal("opened by one admin")
	}
	step("the other admin", ann, true, nil)
	if setting() != "report" {
		t.Fatal("still closed")
	}
}

func TestOpenRoute(t *testing.T) {
	m, _, tid, envs := setup(t)
	if _, _, err := m.Apply(ctxFor(tid, envs["dev"], "dev", "mfa", "tenant_admin"), []byte(testingDoc)); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{202, 200, 400} {
		p := tenancy.Principal{
			Issuer: "https://idp.test", Subject: string(rune('a' + i)), TenantID: tid, EnvironmentID: envs["dev"],
			EnvKind: "dev", Roles: []string{"tenant_admin"}, ACR: "mfa",
		}
		mux := http.NewServeMux()
		m.Routes(mux, func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(w, r.WithContext(tenancy.WithPrincipal(r.Context(), p)))
			})
		})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/environments/qa/open", nil))
		if rec.Code != want {
			t.Fatalf("call %d: %d %s", i, rec.Code, rec.Body)
		}
	}
}
