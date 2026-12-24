// Package regtest builds signed registry fixtures for tests: a fresh Ed25519 trust root and
// the core-ops-demo tool manifests converted to JSON. It is imported only by _test files.
package regtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/contracts"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// KeyID is the trusted key id used by fixtures.
const KeyID = "test:publisher"

// Keys returns a keyring trusting one fresh key, and that key's private half.
func Keys(t testing.TB) (signing.Keyring, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signing.Keyring{KeyID: signing.Ed25519Public(pub)}, priv
}

// PackTool returns the JSON form of domain-packs/core-ops-demo/tools/<file>.yaml, after
// applying edit (may be nil) to the decoded document.
func PackTool(t testing.TB, file string, edit func(map[string]any)) []byte {
	t.Helper()
	_, self, _, _ := runtime.Caller(0)
	path := filepath.Join(filepath.Dir(self), "..", "..", "..", "domain-packs", "core-ops-demo", "tools", file+".yaml")
	raw, err := os.ReadFile(path) // #nosec G304 -- fixed repository path
	if err != nil {
		t.Fatal(err)
	}
	doc, err := contracts.DecodeYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(doc.(map[string]any))
	}
	js, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return js
}

// Register signs and registers the named pack tool (with an optional edit) in ctx's scope, and
// allows its server there: a release refuses a tool whose server is not in mcp_endpoints.
func Register(t testing.TB, ctx context.Context, r *tools.Registry, priv ed25519.PrivateKey,
	file string, edit func(map[string]any),
) tools.Tool {
	t.Helper()
	js := PackTool(t, file, edit)
	sig, err := tools.SignManifest(priv, js)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := r.Register(ctx, js, KeyID, sig)
	if err != nil {
		t.Fatalf("register %s: %v", file, err)
	}
	AllowServer(t, ctx, r.DB, tool.ServerURL)
	return tool
}

// AllowServer adds url to the mcp_endpoints of ctx's environment.
func AllowServer(t testing.TB, ctx context.Context, db tenancy.Beginner, url string) {
	t.Helper()
	setServers(t, ctx, db, `array_append(array_remove(endpoints, $2), $2)`, url)
}

// RemoveServer takes url out of the mcp_endpoints of ctx's environment.
func RemoveServer(t testing.TB, ctx context.Context, db tenancy.Beginner, url string) {
	t.Helper()
	setServers(t, ctx, db, `array_remove(endpoints, $2)`, url)
}

func setServers(t testing.TB, ctx context.Context, db tenancy.Beginner, expr, url string) {
	t.Helper()
	p, err := tenancy.From(ctx)
	if err == nil {
		err = tenancy.WithTx(ctx, db, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE surya.environments SET endpoints = `+expr+` WHERE id::text = $1`, p.EnvironmentID, url)
			return err
		})
	}
	if err != nil {
		t.Fatalf("mcp_endpoints: %v", err)
	}
}

// Ctx returns a context for a principal in (tenant, env).
func Ctx(tenant, env, kind, subject string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp.test", Subject: subject, TenantID: tenant, EnvironmentID: env,
		EnvKind: kind, Roles: roles,
	})
}

// RegisterAgent signs and registers an agent.v1 document (JSON) of pack in ctx's scope.
func RegisterAgent(t testing.TB, ctx context.Context, r *agents.Registry, priv ed25519.PrivateKey, pack, doc string) {
	t.Helper()
	src := agents.Source{Pack: pack, CommitSHA: strings.Repeat("c", 40), BundleDigest: "sha256:" + strings.Repeat("b", 64)}
	if err := tenancy.WithTx(ctx, r.DB, func(tx pgx.Tx) error {
		return r.RegisterTx(ctx, tx, []byte(doc), src, KeyID, signing.Ed25519Private(priv))
	}); err != nil {
		t.Fatal(err)
	}
}
