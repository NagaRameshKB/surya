package a2agw

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestCardSignVerify(t *testing.T) {
	pub, priv := keys(t)
	_, other := keys(t)
	card := map[string]any{"name": "triage", "version": "1.0.0", "skills": []any{map[string]any{"id": "triage"}}}
	signed, err := SignCard(card, "peer:k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	trust := Trust{Keys: map[string]ed25519.PublicKey{"peer:k1": pub}, AllowedJKU: map[string]bool{}}
	raw, _ := json.MarshalIndent(signed, "", "  ") // re-serialised differently: JCS makes it verify
	if _, err := trust.VerifyCard(raw); err != nil {
		t.Fatal(err)
	}
	// A second signature by an untrusted key does not hurt; the trusted one still verifies.
	both, _ := SignCard(signed, "evil", other)
	raw, _ = json.Marshal(both)
	if _, err := trust.VerifyCard(raw); err != nil {
		t.Fatal(err)
	}
	tamper := strings.Replace(string(raw), `"triage"`, `"triage-admin"`, 1)
	forged, _ := SignCard(card, "peer:k1", other) // right kid, wrong key
	fraw, _ := json.Marshal(forged)
	unsigned, _ := json.Marshal(card)
	// Header claims a jku that is not allowlisted.
	hdr := b64.EncodeToString([]byte(`{"alg":"EdDSA","kid":"peer:k1","jku":"https://evil.example/jwks"}`))
	in, _ := signingInput(card, hdr)
	jku := map[string]any{
		"name": "triage", "version": "1.0.0", "skills": card["skills"],
		"signatures": []any{Signature{Protected: hdr, Signature: b64.EncodeToString(ed25519.Sign(priv, in))}},
	}
	jraw, _ := json.Marshal(jku)
	none := b64.EncodeToString([]byte(`{"alg":"none","kid":"peer:k1"}`))
	nraw, _ := json.Marshal(map[string]any{"name": "x", "signatures": []any{Signature{Protected: none, Signature: ""}}})
	for name, r := range map[string]string{
		"tampered": tamper, "wrong key": string(fraw), "unsigned": string(unsigned),
		"jku": string(jraw), "alg none": string(nraw), "garbage": "{", "bad b64": `{"signatures":[{"protected":"!!","signature":"x"}]}`,
		"bad sig b64": `{"signatures":[{"protected":"` + b64.EncodeToString([]byte(`{"alg":"EdDSA","kid":"peer:k1"}`)) + `","signature":"!!"}]}`,
	} {
		if _, err := trust.VerifyCard([]byte(r)); !errors.Is(err, ErrCard) {
			t.Errorf("%s accepted", name)
		}
	}
	trust.AllowedJKU["https://evil.example/jwks"] = true
	if _, err := trust.VerifyCard(jraw); err != nil {
		t.Fatalf("allowlisted jku with pinned key: %v", err)
	}
}
