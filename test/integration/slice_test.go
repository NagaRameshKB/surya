//go:build integration

// Package integration exercises the M1 vertical slice: OIDC token -> principal -> OPA decision
// -> audited secret lease on a real PostgreSQL -> independently verified hash chain.
package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const aud = "surya-api"

// leaseHandler is a minimal API: authorize secret.lease, then ask the broker.
func leaseHandler(az *authz.Authorizer, br *secrets.Broker, kinds map[string]string, tenant string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := tenancy.From(r.Context())
		env := r.URL.Query().Get("env")
		res := authz.Resource{TenantID: tenant, EnvironmentID: env, EnvKind: kinds[env]}
		if _, err := az.Authorize(r.Context(), "secret.lease", res); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		l, err := br.Issue(r.Context(), secrets.Request{
			EnvironmentID: env, Backend: "pg",
			TaskID: "task-" + p.Subject, Tool: "demo-ops/read_metrics", Target: "metrics-ro", TTL: time.Hour,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"lease": l.ID, "user": l.Credential.Username,
			"ttl": l.ExpiresAt.Sub(l.IssuedAt).Seconds(),
		})
	})
}

func TestVerticalSlice(t *testing.T) {
	ctx := context.Background()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"testing": "testing", "prod": "prod"})
	kinds := map[string]string{envs["testing"]: "testing", envs["prod"]: "prod"}
	tpl := "tpl_" + db.Name
	if _, err := db.Admin.Exec(ctx, `CREATE ROLE `+tpl+` NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+tpl)
	})
	br := secrets.NewBroker(db.App)
	for _, e := range []string{"testing", "prod"} {
		br.Register(tid, envs[e], "pg", &secrets.PostgresRoles{
			Admin:     db.Admin,
			Templates: map[string]string{"metrics-ro": tpl},
		})
	}
	is := testoidc.New(t)
	v, err := authn.New(ctx, authn.Config{IssuerURL: is.URL, Audience: aud})
	if err != nil {
		t.Fatal(err)
	}
	az, err := authz.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(v.Middleware(leaseHandler(az, br, kinds, tid)))
	defer srv.Close()

	call := func(env string, claims map[string]any) (int, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/lease?env="+env, nil)
		req.Header.Set("Authorization", "Bearer "+is.Token(t, aud, claims))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body
	}
	scope := func(env, kind, acr string, roles ...string) map[string]any {
		r := make([]any, len(roles))
		for i, x := range roles {
			r[i] = x
		}
		return map[string]any{
			"surya_tenant": tid, "surya_env": envs[env], "surya_env_kind": kind,
			"surya_roles": r, "acr": acr,
		}
	}

	code, body := call(envs["testing"], scope("testing", "testing", "pwd", "tenant_admin"))
	if code != http.StatusOK || body["ttl"] != 300.0 || !strings.HasPrefix(body["user"].(string), "surya_lease_") {
		t.Fatalf("testing lease: %d %v", code, body)
	}
	if code, _ := call(envs["prod"], scope("testing", "testing", "mfa", "tenant_admin")); code != http.StatusForbidden {
		t.Errorf("testing token obtained a prod lease: %d", code)
	}
	if code, _ := call(envs["prod"], scope("prod", "prod", "pwd", "tenant_admin")); code != http.StatusForbidden {
		t.Errorf("prod lease without MFA: %d", code)
	}
	if code, _ := call(envs["prod"], scope("prod", "prod", "mfa", "viewer")); code != http.StatusForbidden {
		t.Errorf("viewer obtained a lease: %d", code)
	}
	if code, _ := call(envs["prod"], scope("prod", "prod", "mfa", "tenant_admin")); code != http.StatusOK {
		t.Errorf("prod admin with MFA: %d", code)
	}

	// Every issued lease produced requested+issued events; the chain verifies independently.
	ver := audit.NewVerifier(tid, nil)
	issued := 0
	err = audit.ReadChain(ctx, db.Auditor, tid, func(r audit.Record) error {
		if r.EventType == "secret.lease.issued" {
			issued++
		}
		return ver.Next(r)
	})
	if head, ferr := ver.Finish(); err != nil || ferr != nil || issued != 2 || head.Seq != 4 {
		t.Fatalf("chain: head=%v issued=%d err=%v/%v", head, issued, err, ferr)
	}

	// Revocation through the broker drops the Postgres role.
	pctx := tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: is.URL, Subject: "alice",
		TenantID: tid, EnvironmentID: envs["testing"], EnvKind: "testing",
	})
	if n, err := br.RevokeTask(pctx, "task-alice"); err != nil || n != 1 {
		t.Fatalf("revoke: %d %v", n, err)
	}
	var left int
	_ = db.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname = $1`, body["user"]).Scan(&left)
	if left != 0 {
		t.Error("revoked lease role still exists")
	}
	err = tenancy.WithTx(pctx, db.App, func(tx pgx.Tx) error {
		_, err := audit.Append(pctx, tx, audit.Event{Type: "test.done"})
		return err
	})
	if err != nil || errors.Is(err, audit.ErrTampered) {
		t.Fatal(err)
	}
}
