package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// sealLabel separates the revocation-handle key from every other use of the KEK.
const sealLabel = "surya secret revocation handle v1"

// ErrSeal is returned when a revocation handle cannot be sealed or opened.
var ErrSeal = errors.New("secrets: revocation handle")

// Sealer encrypts backend revocation handles before they are stored in the lease row
// (docs/design/horizontal-scale.md, section 6): AES-256-GCM under a key derived from the KEK,
// with the lease's identity as associated data, so a handle copied to another row never opens.
type Sealer struct{ aead cipher.AEAD }

// NewSealer derives the handle key from a 32-byte KEK.
func NewSealer(kek []byte) (*Sealer, error) {
	if len(kek) != 32 {
		return nil, fmt.Errorf("%w: KEK must be 32 bytes", ErrSeal)
	}
	key, err := hkdf.Key(sha256.New, kek, nil, sealLabel, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// handleAAD binds a handle to its tenant, environment, lease and backend.
func handleAAD(g Grant, backend string) []byte {
	return []byte(g.TenantID + "|" + g.EnvironmentID + "|" + g.LeaseID + "|" + backend)
}

func (s *Sealer) seal(g Grant, backend string, plain []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plain, handleAAD(g, backend)), nil
}

func (s *Sealer) open(g Grant, backend string, sealed []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n+s.aead.Overhead() {
		return nil, fmt.Errorf("%w: lease %s: malformed", ErrSeal, g.LeaseID)
	}
	plain, err := s.aead.Open(nil, sealed[:n], sealed[n:], handleAAD(g, backend))
	if err != nil {
		return nil, fmt.Errorf("%w: lease %s: does not open", ErrSeal, g.LeaseID)
	}
	return plain, nil
}
