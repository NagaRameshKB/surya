package signing

import (
	"errors"
	"strings"
	"testing"
)

// Development keys (docs/design/quickstart.md, P2 and P3): refused unless allowed, and their
// signatures never verify under a production key with the same bytes.

func TestDevKeysRefusedWithoutFlag(t *testing.T) {
	for _, alg := range []Alg{Ed25519, HybridMLDSA65} {
		k, err := GenerateDevKey(alg)
		if err != nil || !k.Dev() || !k.Public().Dev() {
			t.Fatalf("%s: generate: %v", alg, err)
		}
		if !strings.HasPrefix(k.Seed(), DevPrefix+string(alg)+":") ||
			!strings.HasPrefix(k.Public().String(), DevPrefix+string(alg)+":") {
			t.Fatalf("%s: not marked: %s", alg, k.Public())
		}
		if _, err := ParsePrivateKey(k.Seed()); !errors.Is(err, ErrDevelopmentKey) {
			t.Errorf("%s: seed accepted without the flag: %v", alg, err)
		}
		if _, err := ParsePublicKey(k.Public().String()); !errors.Is(err, ErrDevelopmentKey) {
			t.Errorf("%s: public key accepted without the flag: %v", alg, err)
		}
		if _, err := ParseKeyring(map[string]string{"halt:dev": k.Public().String()}); !errors.Is(err, ErrDevelopmentKey) {
			t.Errorf("%s: keyring accepted a development key: %v", alg, err)
		}
		allow := Parser{AllowDevelopment: true}
		seed, err := allow.PrivateKey(k.Seed())
		if err != nil || !seed.Public().Equal(k.Public()) || !seed.Dev() {
			t.Fatalf("%s: seed round trip with the flag: %v", alg, err)
		}
		kr, err := allow.Keyring(map[string]string{"halt:dev": k.Public().String()})
		if err != nil {
			t.Fatal(err)
		}
		if err := kr.Verify("halt:dev", "halt", []byte("p"), k.Sign("halt", []byte("p"))); err != nil {
			t.Errorf("%s: development signature under the development key: %v", alg, err)
		}
	}
}

func TestDevSignatureNeverVerifiesUnderProductionKey(t *testing.T) {
	for _, alg := range []Alg{Ed25519, HybridMLDSA65} {
		dev, err := GenerateDevKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		// The same bytes relabelled as production: strip the marking.
		prodPub, err := ParsePublicKey(strings.TrimPrefix(dev.Public().String(), DevPrefix))
		if err != nil {
			t.Fatal(err)
		}
		if prodPub.Equal(dev.Public()) {
			t.Fatalf("%s: marking ignored by Equal", alg)
		}
		prod := Keyring{"release:site-1": prodPub}
		sig := dev.Sign("tool", []byte("manifest"))
		if err := prod.Verify("release:site-1", "tool", []byte("manifest"), sig); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: development signature verified under a production key: %v", alg, err)
		}
		// And the other way: a production signature never verifies under a development entry.
		prodSeed, err := ParsePrivateKey(strings.TrimPrefix(dev.Seed(), DevPrefix))
		if err != nil {
			t.Fatal(err)
		}
		devKR := Keyring{"release:dev": dev.Public()}
		if err := devKR.Verify("release:dev", "tool", []byte("manifest"), prodSeed.Sign("tool", []byte("manifest"))); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: production signature verified under a development key: %v", alg, err)
		}
	}
	if _, err := GenerateDevKey("rsa"); err == nil {
		t.Error("unknown algorithm accepted")
	}
}
