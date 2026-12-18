// Package signing is the signature scheme shared by the tool and prompt registries, halt state
// and release bundles. Keys carry their algorithm (issue 9): Ed25519, or the hybrid
// Ed25519 + ML-DSA-65 (issue 10), where both halves must verify. The message signed is
// "surya.<kind>.v1<alg suffix>\n" || sha256hex(payload). Verifying keys come only from a Keyring
// built from trusted configuration, never from the signed artifact, and the keyring entry alone
// decides the algorithm. (M3; docs/design/hybrid-signatures.md)
package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
)

// ErrSignature is returned for any verification failure.
var ErrSignature = errors.New("signing: signature invalid or key not trusted")

var keyIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,63}$`)

// Keyring maps trusted key ids to public keys.
type Keyring map[string]PublicKey

// ParseKeyring decodes {key_id: encoded public key} (see ParsePublicKey) and rejects malformed
// entries and development keys.
func ParseKeyring(in map[string]string) (Keyring, error) { return Parser{}.Keyring(in) }

// Keyring decodes {key_id: encoded public key} with p (see Parser.PublicKey).
func (p Parser) Keyring(in map[string]string) (Keyring, error) {
	kr := Keyring{}
	for id, enc := range in {
		pub, err := p.PublicKey(enc)
		if errors.Is(err, ErrDevelopmentKey) {
			return nil, fmt.Errorf("signing: trusted key %q: %w", id, err)
		}
		if err != nil || !keyIDRE.MatchString(id) {
			return nil, fmt.Errorf("signing: bad trusted key %q", id)
		}
		kr[id] = pub
	}
	return kr, nil
}

// Digest is the hex SHA-256 of payload.
func Digest(payload []byte) string {
	s := sha256.Sum256(payload)
	return hex.EncodeToString(s[:])
}

// message is what a key signs. A development key's message carries "+dev" before the
// algorithm, so no signature it makes verifies under a production key with the same bytes.
func message(alg Alg, dev bool, kind string, payload []byte) []byte {
	suffix := ""
	switch {
	case dev:
		suffix = "+dev+" + string(alg)
	case alg != Ed25519:
		suffix = "+" + string(alg)
	}
	return []byte("surya." + kind + ".v1" + suffix + "\n" + Digest(payload))
}

// Sign signs payload for kind (e.g. "tool", "prompt") with an Ed25519 key.
func Sign(priv ed25519.PrivateKey, kind string, payload []byte) []byte {
	return ed25519.Sign(priv, message(Ed25519, false, kind, payload))
}

// Verify checks sig over payload with the trusted key keyID, using that key's algorithm.
func (k Keyring) Verify(keyID, kind string, payload, sig []byte) error {
	pub, ok := k[keyID]
	if !ok || !pub.verify(message(pub.Alg(), pub.dev, kind, payload), sig) {
		return ErrSignature
	}
	return nil
}
