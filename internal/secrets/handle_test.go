package secrets_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

// revocationLog is a token endpoint that hands out a fresh token per exchange and records
// every token it is asked to revoke.
type revocationLog struct {
	mu      sync.Mutex
	n       int
	revoked []string
}

func (rl *revocationLog) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		rl.mu.Lock()
		defer rl.mu.Unlock()
		switch r.URL.Path {
		case "/token":
			rl.n++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-` + string(rune('a'+rl.n)) + `","token_type":"Bearer","expires_in":60}`))
		case "/revoke":
			rl.revoked = append(rl.revoked, r.Form.Get("token"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (rl *revocationLog) tokens() []string {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return append([]string(nil), rl.revoked...)
}

var testKEK = bytes.Repeat([]byte{7}, 32)

// replica is one agentgw process: its own broker and its own TokenExchange, sharing only the
// database with the other replicas.
func replica(t *testing.T, db *testpg.DB, srv *httptest.Server, kek []byte) *secrets.Broker {
	t.Helper()
	b := secrets.NewBroker(db.App)
	if kek != nil {
		s, err := secrets.NewSealer(kek)
		if err != nil {
			t.Fatal(err)
		}
		b.Sealer = s
	}
	b.RegisterShared("idp", &secrets.TokenExchange{
		Endpoint: srv.URL + "/token", RevokeURL: srv.URL + "/revoke", ClientID: "broker",
		ClientSecret:  func(context.Context) (string, error) { return "s", nil },
		SubjectToken:  func(context.Context) (string, error) { return "w", nil },
		AllowedTarget: map[string]string{"orders": "https://orders.internal"},
	})
	return b
}

func scopeCtx(t *testing.T, db *testpg.DB) context.Context {
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: "svc", TenantID: tid, EnvironmentID: envs["dev"], EnvKind: "dev",
	})
}

func idpReq() secrets.Request {
	return secrets.Request{Backend: "idp", TaskID: "task-1", Tool: "demo/read", Target: "orders"}
}

// Gap 3 of docs/design/horizontal-scale.md: a token issued by one replica is revoked at the
// endpoint when another replica (or the issuing one after a restart) revokes the lease.
// Before the fix the second replica found no token in its memory, called nothing, and the
// broker recorded the revocation as confirmed.
func TestTokenRevokedByOtherReplica(t *testing.T) {
	db := testpg.New(t)
	ctx := scopeCtx(t, db)
	rl := &revocationLog{}
	srv := rl.server(t)
	a, b := replica(t, db, srv, testKEK), replica(t, db, srv, testKEK)

	l, err := a.Issue(ctx, idpReq())
	if err != nil {
		t.Fatal(err)
	}
	if l.Credential.Handle != nil {
		t.Fatal("the revocation handle must never reach the caller")
	}
	if err := b.Revoke(ctx, l.ID); err != nil {
		t.Fatal(err)
	}
	if got := rl.tokens(); len(got) != 1 || got[0] != l.Credential.Secret {
		t.Fatalf("revocation endpoint got %v, want [%s]", got, l.Credential.Secret)
	}
	var handle []byte
	var confirmed bool
	if err := db.Admin.QueryRow(context.Background(), `SELECT revocation_handle, backend_revoked_at IS NOT NULL
		FROM surya.secret_leases WHERE id = $1`, l.ID).Scan(&handle, &confirmed); err != nil {
		t.Fatal(err)
	}
	if !confirmed || handle != nil {
		t.Fatalf("confirmed=%v handle kept=%v: the handle must be cleared on confirmation", confirmed, handle != nil)
	}

	// The kill-switch path (RevokeTask) on a third replica works the same way.
	l2, err := a.Issue(ctx, idpReq())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := replica(t, db, srv, testKEK).RevokeTask(ctx, "task-1"); err != nil || n != 1 {
		t.Fatalf("revoke task: %d %v", n, err)
	}
	if got := rl.tokens(); len(got) != 2 || got[1] != l2.Credential.Secret {
		t.Fatalf("revocation endpoint got %v", got)
	}
}

// The handle is stored sealed and bound to its row: the token is not in the database, a
// handle copied to another lease does not open (that revocation stays unconfirmed), and a
// replica with another KEK cannot open it either.
func TestRevocationHandleSealedAndBound(t *testing.T) {
	db := testpg.New(t)
	ctx := scopeCtx(t, db)
	rl := &revocationLog{}
	srv := rl.server(t)
	a := replica(t, db, srv, testKEK)
	l1, err := a.Issue(ctx, idpReq())
	if err != nil {
		t.Fatal(err)
	}
	l2, err := a.Issue(ctx, idpReq())
	if err != nil {
		t.Fatal(err)
	}
	var h1 []byte
	if err := db.Admin.QueryRow(context.Background(), `SELECT revocation_handle FROM surya.secret_leases WHERE id = $1`,
		l1.ID).Scan(&h1); err != nil || len(h1) == 0 {
		t.Fatalf("no handle stored: %v", err)
	}
	if bytes.Contains(h1, []byte(l1.Credential.Secret)) {
		t.Fatal("token stored in plaintext")
	}
	if _, err := db.Admin.Exec(context.Background(), `UPDATE surya.secret_leases SET revocation_handle = $1 WHERE id = $2`,
		h1, l2.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.Revoke(ctx, l2.ID); !errors.Is(err, secrets.ErrSeal) {
		t.Fatalf("a handle moved to another lease must not open: %v", err)
	}
	other := replica(t, db, srv, bytes.Repeat([]byte{8}, 32))
	if err := other.Revoke(ctx, l1.ID); !errors.Is(err, secrets.ErrSeal) {
		t.Fatalf("another KEK must not open the handle: %v", err)
	}
	if got := rl.tokens(); len(got) != 0 {
		t.Fatalf("nothing should have been revoked yet: %v", got)
	}
	var unconfirmed int
	if err := db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.secret_leases
		WHERE revoked_at IS NOT NULL AND backend_revoked_at IS NULL`).Scan(&unconfirmed); err != nil || unconfirmed != 2 {
		t.Fatalf("failed revocations must stay unconfirmed: %d %v", unconfirmed, err)
	}
}

// A backend that returns a handle is refused without a sealer (fail closed): its credential
// could not be revoked early, so it is revoked at once and no lease is issued.
func TestHandleWithoutSealerRefused(t *testing.T) {
	db := testpg.New(t)
	ctx := scopeCtx(t, db)
	rl := &revocationLog{}
	srv := rl.server(t)
	if _, err := replica(t, db, srv, nil).Issue(ctx, idpReq()); err == nil || !strings.Contains(err.Error(), "no sealer") {
		t.Fatalf("issued without a sealer: %v", err)
	}
	if got := rl.tokens(); len(got) != 1 {
		t.Fatalf("the minted token must be revoked: %v", got)
	}
	if _, err := secrets.NewSealer([]byte("short")); !errors.Is(err, secrets.ErrSeal) {
		t.Fatalf("short KEK accepted: %v", err)
	}
}

// A live lease with no handle is never confirmed (the token may still be valid); once the
// lease has expired the token is dead and the revocation is confirmed.
func TestRevokeWithoutHandle(t *testing.T) {
	rl := &revocationLog{}
	srv := rl.server(t)
	now := time.Now()
	te := &secrets.TokenExchange{RevokeURL: srv.URL + "/revoke", Now: func() time.Time { return now }}
	g := secrets.Grant{LeaseID: "l1", ExpiresAt: now.Add(time.Minute)}
	if err := te.Revoke(context.Background(), g); err == nil {
		t.Fatal("live lease without a handle reported as revoked")
	}
	now = now.Add(2 * time.Minute)
	if err := te.Revoke(context.Background(), g); err != nil {
		t.Fatalf("expired lease: %v", err)
	}
	if got := rl.tokens(); len(got) != 0 {
		t.Fatalf("nothing to revoke, yet the endpoint was called: %v", got)
	}
}
