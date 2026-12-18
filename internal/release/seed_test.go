package release_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release"
)

// TestSeedDevelopment: the quick start loads a pack without GitHub only with a development
// release key, and what it loads verifies only under development keyrings (P3).
func TestSeedDevelopment(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	raw := encode(t, sha(1), files(t, ""))
	// The fixture's production release key: refused, nothing stored.
	if _, err := f.svc.SeedDevelopment(ctx, f.tid, f.envs["dev"], raw); !errors.Is(err, release.ErrNotDevelopment) {
		t.Fatalf("production key seeded: %v", err)
	}
	dev, err := signing.GenerateDevKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	devRing := signing.Keyring{"release:dev": dev.Public()}
	svc := &release.Service{
		DB: f.db.App, Tools: &tools.Registry{DB: f.db.App, Keys: devRing}, Prompts: &prompts.Registry{DB: f.db.App, Keys: devRing},
		Trusted: devRing, KeyID: "release:dev", Key: dev,
	}
	if _, err := svc.SeedDevelopment(ctx, f.tid, f.envs["prod"], raw); !errors.Is(err, release.ErrForbidden) {
		t.Fatalf("seeded into prod: %v", err)
	}
	if _, err := svc.SeedDevelopment(ctx, f.tid, "00000000-0000-4000-8000-000000000001", raw); !errors.Is(err, release.ErrNotFound) {
		t.Fatalf("unknown environment: %v", err)
	}
	if _, err := svc.SeedDevelopment(ctx, f.tid, f.envs["dev"], []byte("{")); !errors.Is(err, release.ErrInvalid) {
		t.Fatalf("garbage bundle: %v", err)
	}
	acc, err := svc.SeedDevelopment(ctx, f.tid, f.envs["dev"], raw)
	if err != nil || acc.Deployed == nil || !strings.HasPrefix(acc.Digest, "sha256:") {
		t.Fatalf("seed: %+v %v", acc, err)
	}
	if again, err := svc.SeedDevelopment(ctx, f.tid, f.envs["dev"], raw); err != nil || again.Digest != acc.Digest {
		t.Fatalf("reseed: %+v %v", again, err)
	}
	runner := f.as("dev", "runner", "", "viewer")
	if p, err := svc.Prompts.Load(runner, "triage"); err != nil || p.Text == "" {
		t.Fatalf("development keyring cannot load the seeded prompt: %v", err)
	}
	// The same key bytes trusted as a production key: the seeded prompt and tools do not verify.
	prodPub, err := signing.ParsePublicKey(strings.TrimPrefix(dev.Public().String(), signing.DevPrefix))
	if err != nil {
		t.Fatal(err)
	}
	prodRing := signing.Keyring{"release:dev": prodPub}
	if _, err := (&prompts.Registry{DB: f.db.App, Keys: prodRing}).Load(runner, "triage"); err == nil {
		t.Error("seeded prompt verified under a production key")
	}
	if _, err := (&tools.Registry{DB: f.db.App, Keys: prodRing}).Lookup(runner, "demo-ops/read_metrics"); err == nil {
		t.Error("seeded tool verified under a production key")
	}
	var seeded int
	if err := f.db.Admin.QueryRow(ctx, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'release.bundle_seeded'`).Scan(&seeded); err != nil || seeded != 1 {
		t.Fatalf("seed audit records: %d %v", seeded, err)
	}
	if _, n, err := audit.VerifyDB(ctx, f.db.Admin, f.tid, nil); err != nil || n == 0 {
		t.Fatalf("ledger %d %v", n, err)
	}
}
