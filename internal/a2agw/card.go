package a2agw

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// ErrCard is returned for any peer card that does not verify.
var ErrCard = errors.New("a2agw: agent card signature invalid or signer not trusted")

// Signature is an A2A AgentCardSignature: a JWS (RFC 7515) with a detached payload, the
// RFC 8785 canonical form of the card without its "signatures" member.
type Signature struct {
	Protected string `json:"protected"`
	Signature string `json:"signature"`
}

type jwsHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ,omitempty"`
	Jku string `json:"jku,omitempty"`
}

var b64 = base64.RawURLEncoding

// signingInput returns BASE64URL(protected) "." BASE64URL(JCS(card \ signatures)).
func signingInput(card map[string]any, protected string) ([]byte, error) {
	body := make(map[string]any, len(card))
	for k, v := range card {
		if k != "signatures" {
			body[k] = v
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	canon, err := Canonicalize(raw)
	if err != nil {
		return nil, err
	}
	return []byte(protected + "." + b64.EncodeToString(canon)), nil
}

// SignCard returns card with one EdDSA signature by kid appended to "signatures".
func SignCard(card map[string]any, kid string, priv ed25519.PrivateKey) (map[string]any, error) {
	hdr, _ := json.Marshal(jwsHeader{Alg: "EdDSA", Kid: kid, Typ: "JOSE"})
	protected := b64.EncodeToString(hdr)
	in, err := signingInput(card, protected)
	if err != nil {
		return nil, err
	}
	sig := Signature{Protected: protected, Signature: b64.EncodeToString(ed25519.Sign(priv, in))}
	out := make(map[string]any, len(card)+1)
	for k, v := range card {
		out[k] = v
	}
	var sigs []any
	if prev, ok := card["signatures"].([]any); ok {
		sigs = append(sigs, prev...)
	}
	out["signatures"] = append(sigs, sig)
	return out, nil
}

// Trust is the verifier's trust configuration: pinned signer keys by kid, and the jku URLs
// a header may name. Keys are never fetched from, or chosen by, the card itself.
type Trust struct {
	Keys       map[string]ed25519.PublicKey
	AllowedJKU map[string]bool
}

// VerifyCard parses a peer card and returns it if at least one signature verifies under a
// trusted key. Signatures with other algorithms, unknown kids or unlisted jku are ignored.
func (t Trust) VerifyCard(raw []byte) (map[string]any, error) {
	var card map[string]any
	if err := json.Unmarshal(raw, &card); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCard, err)
	}
	var sigs []Signature
	if s, ok := card["signatures"]; ok {
		js, _ := json.Marshal(s)
		_ = json.Unmarshal(js, &sigs)
	}
	for _, s := range sigs {
		if t.verifyOne(card, s) {
			return card, nil
		}
	}
	return nil, ErrCard
}

func (t Trust) verifyOne(card map[string]any, s Signature) bool {
	hb, err := b64.DecodeString(s.Protected)
	if err != nil {
		return false
	}
	var h jwsHeader
	if json.Unmarshal(hb, &h) != nil || h.Alg != "EdDSA" {
		return false
	}
	if h.Jku != "" && !t.AllowedJKU[h.Jku] {
		return false
	}
	pub, ok := t.Keys[h.Kid]
	if !ok || signing.CheckEd25519(pub) != nil { // a small-order key verifies forgeries
		return false
	}
	sig, err := b64.DecodeString(s.Signature)
	if err != nil {
		return false
	}
	in, err := signingInput(card, s.Protected)
	return err == nil && ed25519.Verify(pub, in, sig)
}
