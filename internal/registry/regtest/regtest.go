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
	"testing"

	"github.com/NagaRameshKB/surya/contracts"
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

// Register signs and registers the named pack tool (with an optional edit) in ctx's scope.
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
	return tool
}

// Ctx returns a context for a principal in (tenant, env).
func Ctx(tenant, env, kind, subject string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp.test", Subject: subject, TenantID: tenant, EnvironmentID: env,
		EnvKind: kind, Roles: roles,
	})
}
