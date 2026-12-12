// Package signing is the Ed25519 signing scheme shared by the tool and prompt registries:
// signature = Ed25519(key, "surya.<kind>.v1\n" || sha256(payload)). Verifying keys come only
// from a Keyring built from trusted configuration, never from the signed artifact. (M3)
package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
)

// ErrSignature is returned for any verification failure.
var ErrSignature = errors.New("signing: signature invalid or key not trusted")

var keyIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,63}$`)

// Keyring maps trusted key ids to Ed25519 public keys.
type Keyring map[string]ed25519.PublicKey

// ParseKeyring decodes {key_id: base64(public key)} and rejects malformed entries.
func ParseKeyring(in map[string]string) (Keyring, error) {
	kr := Keyring{}
	for id, b64 := range in {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) != ed25519.PublicKeySize || !keyIDRE.MatchString(id) {
			return nil, fmt.Errorf("signing: bad trusted key %q", id)
		}
		kr[id] = ed25519.PublicKey(raw)
	}
	return kr, nil
}

// Digest is the hex SHA-256 of payload.
func Digest(payload []byte) string {
	s := sha256.Sum256(payload)
	return hex.EncodeToString(s[:])
}

func message(kind string, payload []byte) []byte {
	return []byte("surya." + kind + ".v1\n" + Digest(payload))
}

// Sign signs payload for kind (e.g. "tool", "prompt").
func Sign(priv ed25519.PrivateKey, kind string, payload []byte) []byte {
	return ed25519.Sign(priv, message(kind, payload))
}

// Verify checks sig over payload with the trusted key keyID.
func (k Keyring) Verify(keyID, kind string, payload, sig []byte) error {
	pub, ok := k[keyID]
	if !ok || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, message(kind, payload), sig) {
		return ErrSignature
	}
	return nil
}
