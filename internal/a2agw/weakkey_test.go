package a2agw

import (
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"
)

// A card "signed" under the all-zero placeholder key: R is the identity and S is 0, which
// verifies for every message whose challenge is a multiple of the key's order (4). A pinned
// small-order key must never be trusted (placeholder keys advisory).
func TestSmallOrderCardKeyIsNotTrusted(t *testing.T) {
	_, priv := keys(t)
	raw, err := BuildCard(CardConfig{
		Name: "triage", Description: "Ops triage", Version: "1.0.0", URL: "https://agents.example/a2a",
		Organization: "Example", OrgURL: "https://example.com", OIDCIssuer: "https://idp.example/",
	}, "real", priv)
	if err != nil {
		t.Fatal(err)
	}
	var card map[string]any
	if err := json.Unmarshal(raw, &card); err != nil {
		t.Fatal(err)
	}
	zero := make(ed25519.PublicKey, ed25519.PublicKeySize)
	sig := make([]byte, ed25519.SignatureSize)
	sig[0] = 1 // R = identity, S = 0
	order := new(big.Int).SetBytes([]byte{
		0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6, 0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed,
	})
	protected := b64.EncodeToString([]byte(`{"alg":"EdDSA","kid":"placeholder"}`))
	forged := false
	for i := 0; i < 256 && !forged; i++ {
		card["description"] = fmt.Sprintf("forged %d", i)
		in, err := signingInput(card, protected)
		if err != nil {
			t.Fatal(err)
		}
		h := sha512.Sum512(slices.Concat(sig[:32], zero, in))
		slices.Reverse(h[:])
		if k := new(big.Int).Mod(new(big.Int).SetBytes(h[:]), order); k.Bit(0)|k.Bit(1) == 0 {
			forged = ed25519.Verify(zero, in, sig)
		}
	}
	if !forged {
		t.Fatal("could not build the forgery; the test is not exercising anything")
	}
	card["signatures"] = []Signature{{Protected: protected, Signature: b64.EncodeToString(sig)}}
	out, _ := json.Marshal(card)
	trust := Trust{Keys: map[string]ed25519.PublicKey{"placeholder": zero}}
	if _, err := trust.VerifyCard(out); !errors.Is(err, ErrCard) {
		t.Fatalf("card forged under a small-order key accepted: %v", err)
	}
}
