package signing

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
)

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	kr, err := ParseKeyring(map[string]string{"release:1": base64.StdEncoding.EncodeToString(pub), "release:pq": mustKey(t, HybridMLDSA65).Public().String()})
	if err != nil {
		t.Fatal(err)
	}
	sig := Sign(priv, "tool", []byte("manifest"))
	if err := kr.Verify("release:1", "tool", []byte("manifest"), sig); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"tampered payload": kr.Verify("release:1", "tool", []byte("manifest!"), sig),
		"other kind":       kr.Verify("release:1", "prompt", []byte("manifest"), sig),
		"unknown key":      kr.Verify("attacker", "tool", []byte("manifest"), sig),
		"short sig":        kr.Verify("release:1", "tool", []byte("manifest"), sig[:10]),
	} {
		if !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []map[string]string{{"k": "!!"}, {"k": "AAAA"}, {"BAD ID": base64.StdEncoding.EncodeToString(pub)}} {
		if _, err := ParseKeyring(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if len(Digest(nil)) != 64 {
		t.Fatal("digest")
	}
}
