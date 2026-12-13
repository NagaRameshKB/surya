package release_test

import (
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// The release service refuses to start when any keyring does not trust its signing key
// (same id, same key and algorithm), so it can never write bundles nobody will verify.
func TestCheckRefusesUntrustedReleaseKey(t *testing.T) {
	f := newFixture(t)
	other, err := signing.GenerateKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	svc := *f.svc
	svc.Key = other
	if err := svc.Check(); err == nil || !strings.Contains(err.Error(), "does not trust release key") {
		t.Errorf("foreign key: %v", err)
	}
	svc.Key = signing.PrivateKey{}
	if err := svc.Check(); err == nil {
		t.Error("missing key accepted")
	}
}
