package secrets_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func TestPostgresRolesLifecycle(t *testing.T) {
	db := testpg.New(t)
	ctx := context.Background()
	tpl := "tpl_" + db.Name
	if _, err := db.Admin.Exec(ctx, `CREATE ROLE `+tpl+` NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+tpl) })
	be := &secrets.PostgresRoles{Admin: db.Admin, Templates: map[string]string{"orders-ro": tpl}}
	g := secrets.Grant{
		LeaseID: "0b7c3a52-8f3e-4b8e-9b1a-0c1d2e3f4a5b", Target: "orders-ro",
		ExpiresAt: time.Now().Add(90 * time.Second),
	}

	if _, err := be.Issue(ctx, secrets.Grant{LeaseID: g.LeaseID, Target: "superuser"}); err == nil {
		t.Fatal("unlisted target must be refused")
	}
	cred, err := be.Issue(ctx, g)
	if err != nil {
		t.Fatal(err)
	}
	var validUntil time.Time
	var member bool
	err = db.Admin.QueryRow(ctx, `SELECT rolvaliduntil, pg_has_role(rolname, $2, 'MEMBER')
		FROM pg_roles WHERE rolname = $1`, cred.Username, tpl).Scan(&validUntil, &member)
	if err != nil || !member || validUntil.Sub(g.ExpiresAt).Abs() > time.Millisecond {
		t.Fatalf("role not scoped: valid_until=%v member=%v err=%v", validUntil, member, err)
	}
	login := func(user, pw string) error {
		cf := db.ConnConfigAs(user)
		cf.Password = pw
		c, err := pgx.ConnectConfig(ctx, cf)
		if err == nil {
			_ = c.Close(ctx)
		}
		return err
	}
	if err := login(cred.Username, cred.Secret); err != nil {
		t.Fatalf("lease credential must log in: %v", err)
	}
	if login(cred.Username, "wrong") == nil {
		t.Fatal("wrong password accepted: lease roles must use password auth (see scripts/pg-test.sh)")
	}
	expired := secrets.Grant{
		LeaseID: "1b7c3a52-8f3e-4b8e-9b1a-0c1d2e3f4a5b", Target: "orders-ro",
		ExpiresAt: time.Now().Add(-time.Second),
	}
	ecred, err := be.Issue(ctx, expired)
	if err != nil {
		t.Fatal(err)
	}
	if login(ecred.Username, ecred.Secret) == nil {
		t.Fatal("lease past VALID UNTIL must not log in")
	}
	_ = be.Revoke(ctx, expired)
	if err := be.Revoke(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := login(cred.Username, cred.Secret); err == nil {
		t.Fatal("revoked lease must not log in")
	}
	if err := be.Revoke(ctx, g); err != nil {
		t.Fatalf("revoking a dropped role is idempotent: %v", err)
	}
}

func tokenServer(t *testing.T, expiresIn int64, status int) (*httptest.Server, *atomic.Int32) {
	revoked := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		user, _, _ := r.BasicAuth()
		if user != "broker" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/token":
			if status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
				r.Form.Get("audience") != "https://orders.internal" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at-1", "token_type": "Bearer",
				"expires_in": expiresIn,
			})
		case "/revoke":
			revoked.Add(1)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, revoked
}

func exchanger(srv *httptest.Server, revoke bool) *secrets.TokenExchange {
	te := &secrets.TokenExchange{
		Endpoint: srv.URL + "/token", ClientID: "broker",
		ClientSecret:  func(context.Context) (string, error) { return "from-spiffe", nil },
		SubjectToken:  func(context.Context) (string, error) { return "workload-token", nil },
		AllowedTarget: map[string]string{"orders": "https://orders.internal"},
	}
	if revoke {
		te.RevokeURL = srv.URL + "/revoke"
	}
	return te
}

func TestTokenExchange(t *testing.T) {
	ctx := context.Background()
	g := secrets.Grant{LeaseID: "l1", Target: "orders", Tool: "demo/read", ExpiresAt: time.Now().Add(60 * time.Second)}

	srv, revoked := tokenServer(t, 60, http.StatusOK)
	te := exchanger(srv, true)
	cred, err := te.Issue(ctx, g)
	if err != nil || cred.Secret != "at-1" || cred.Kind != "bearer" {
		t.Fatalf("issue: %+v %v", cred, err)
	}
	if string(cred.Handle) != "at-1" {
		t.Fatalf("with a revocation endpoint the token is the handle: %q", cred.Handle)
	}
	g.Handle = cred.Handle
	if err := te.Revoke(ctx, g); err != nil || revoked.Load() != 1 {
		t.Fatalf("revoke: %v (%d calls)", err, revoked.Load())
	}

	long, revokedLong := tokenServer(t, 3600, http.StatusOK)
	if _, err := exchanger(long, true).Issue(ctx, g); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("token outliving the lease must be refused: %v", err)
	}
	if revokedLong.Load() != 1 {
		t.Error("refused long-lived token must be revoked immediately")
	}
	if _, err := exchanger(srv, false).Issue(ctx, secrets.Grant{Target: "payments"}); err == nil {
		t.Error("unlisted target must be refused")
	}
	failing, _ := tokenServer(t, 60, http.StatusForbidden)
	if _, err := exchanger(failing, false).Issue(ctx, g); err == nil {
		t.Error("non-200 must fail")
	}
	noRevoke := exchanger(srv, false)
	if c, err := noRevoke.Issue(ctx, g); err != nil || c.Handle != nil {
		t.Fatalf("without a revocation endpoint nothing is kept: %q %v", c.Handle, err)
	}
	if err := noRevoke.Revoke(ctx, g); err != nil {
		t.Errorf("without a revocation endpoint expiry is the revocation: %v", err)
	}
	broken := exchanger(srv, false)
	broken.Endpoint = "http://127.0.0.1:1/token"
	broken.HTTP = &http.Client{Timeout: time.Second}
	if _, err := broken.Issue(ctx, g); err == nil {
		t.Error("unreachable endpoint must fail")
	}
}

// A failed revocation call reports an error, so the broker keeps the lease unconfirmed and
// its retry (with the handle from the lease row) revokes the token later.
func TestTokenExchangeRevokeRetryKeepsToken(t *testing.T) {
	ctx := context.Background()
	g := secrets.Grant{LeaseID: "l1", Target: "orders", Tool: "demo/read", ExpiresAt: time.Now().Add(60 * time.Second)}
	down := &atomic.Bool{}
	var revoked []string
	tokens, _ := tokenServer(t, 60, http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		revoked = append(revoked, r.Form.Get("token"))
	}))
	t.Cleanup(srv.Close)
	te := exchanger(tokens, false)
	te.RevokeURL = srv.URL
	cred, err := te.Issue(ctx, g)
	if err != nil {
		t.Fatal(err)
	}
	g.Handle = cred.Handle
	down.Store(true)
	if err := te.Revoke(ctx, g); err == nil {
		t.Fatal("failed revocation reported as done")
	}
	down.Store(false)
	if err := te.Revoke(ctx, g); err != nil || len(revoked) != 1 || revoked[0] != "at-1" {
		t.Fatalf("retry did not revoke the token: %v %v", revoked, err)
	}
}

// secret_backends in the agentgw config name no client secret, so the gateway builds a
// TokenExchange without ClientSecret: it must act as a public client (client_id in the form,
// no Basic credentials) instead of calling a nil function on the first lease.
func TestTokenExchangePublicClient(t *testing.T) {
	var gotID string
	var gotBasic bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		_, _, gotBasic = r.BasicAuth()
		gotID = r.Form.Get("client_id")
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-p", "expires_in": 30})
		}
	}))
	t.Cleanup(srv.Close)
	te := &secrets.TokenExchange{
		Endpoint: srv.URL + "/token", RevokeURL: srv.URL + "/revoke", ClientID: "surya-agentgw",
		SubjectToken:  func(context.Context) (string, error) { return "workload-token", nil },
		AllowedTarget: map[string]string{"orders": "orders"},
	}
	g := secrets.Grant{LeaseID: "l1", Target: "orders", Tool: "demo/read", ExpiresAt: time.Now().Add(60 * time.Second)}
	cred, err := te.Issue(context.Background(), g)
	if err != nil || cred.Secret != "at-p" || gotID != "surya-agentgw" || gotBasic {
		t.Fatalf("issue as a public client: %+v %v (client_id %q, basic %v)", cred, err, gotID, gotBasic)
	}
	g.Handle = cred.Handle
	gotID = ""
	if err := te.Revoke(context.Background(), g); err != nil || gotID != "surya-agentgw" || gotBasic {
		t.Fatalf("revoke as a public client: %v (client_id %q, basic %v)", err, gotID, gotBasic)
	}
}
