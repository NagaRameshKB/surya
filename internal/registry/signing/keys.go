package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

// Alg is a signature algorithm id, as written before ':' in an encoded key.
type Alg string

const (
	// Ed25519 is the classical algorithm; its keys may be written without a prefix.
	Ed25519 Alg = "ed25519"
	// HybridMLDSA65 is Ed25519 + ML-DSA-65 (FIPS 204); both signatures must verify.
	HybridMLDSA65 Alg = "ed25519+mldsa65"
)

// Sizes of the hybrid encoding: public key = Ed25519 ‖ ML-DSA-65, signature likewise.
const (
	HybridPublicKeySize = ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize
	HybridSignatureSize = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
	hybridSeedSize      = ed25519.SeedSize + mldsa.PrivateKeySize
)

var errKey = errors.New("signing: malformed key")

// DevPrefix marks development key material (docs/design/quickstart.md): "dev-<alg>:base64".
// A development key signs a different message than a production key with the same bytes
// (domain separation), and parsing one fails unless the caller allows development keys.
const DevPrefix = "dev-"

// ErrDevelopmentKey is returned for a development key where development keys are not allowed.
var ErrDevelopmentKey = errors.New("signing: development key refused (start the gateway with -development only for the quick start)")

// PublicKey is a verifying key of one algorithm.
type PublicKey struct {
	ed  ed25519.PublicKey
	ml  *mldsa.PublicKey // nil for Ed25519
	dev bool             // development material: signs and verifies the "+dev" message only
}

// Ed25519Public wraps an Ed25519 public key.
func Ed25519Public(pub ed25519.PublicKey) PublicKey { return PublicKey{ed: pub} }

// Alg reports the key's algorithm.
func (p PublicKey) Alg() Alg {
	if p.ml != nil {
		return HybridMLDSA65
	}
	return Ed25519
}

// Dev reports whether the key is development material.
func (p PublicKey) Dev() bool { return p.dev }

// Equal reports whether p and o are the same key of the same algorithm and marking.
func (p PublicKey) Equal(o PublicKey) bool {
	if p.Alg() != o.Alg() || p.dev != o.dev || !p.ed.Equal(o.ed) {
		return false
	}
	return p.ml == nil || p.ml.Equal(o.ml)
}

// String encodes the key as configuration text (ParsePublicKey's input).
func (p PublicKey) String() string {
	raw := bytes.Clone(p.ed)
	if p.ml != nil {
		raw = append(raw, p.ml.Bytes()...)
	}
	return encode(p.Alg(), p.dev, raw)
}

// encode writes "alg:base64", "dev-alg:base64", or bare base64 for a production Ed25519 key.
func encode(alg Alg, dev bool, raw []byte) string {
	b64 := base64.StdEncoding.EncodeToString(raw)
	switch {
	case dev:
		return DevPrefix + string(alg) + ":" + b64
	case alg == Ed25519:
		return b64
	}
	return string(alg) + ":" + b64
}

func (p PublicKey) verify(msg, sig []byte) bool {
	if len(p.ed) != ed25519.PublicKeySize {
		return false
	}
	if p.ml == nil {
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(p.ed, msg, sig)
	}
	if len(sig) != HybridSignatureSize {
		return false
	}
	edOK := ed25519.Verify(p.ed, msg, sig[:ed25519.SignatureSize])
	mlOK := mldsa.Verify(p.ml, msg, sig[ed25519.SignatureSize:], nil) == nil
	return edOK && mlOK
}

// split separates "[dev-]alg:base64" (or bare base64, meaning production Ed25519).
func split(s string) (Alg, bool, []byte, error) {
	alg, b64, dev := Ed25519, s, false
	if a, rest, ok := strings.Cut(s, ":"); ok {
		alg, b64 = Alg(a), rest
		if after, ok := strings.CutPrefix(a, DevPrefix); ok {
			alg, dev = Alg(after), true
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", false, nil, errKey
	}
	return alg, dev, raw, nil
}

// Parser decodes keys. Its zero value refuses development keys (ErrDevelopmentKey); only a
// process started with -development sets AllowDevelopment.
type Parser struct{ AllowDevelopment bool }

// ParsePublicKey decodes a production public key; see Parser.PublicKey.
func ParsePublicKey(s string) (PublicKey, error) { return Parser{}.PublicKey(s) }

// ParsePrivateKey decodes a production signing seed; see Parser.PrivateKey.
func ParsePrivateKey(s string) (PrivateKey, error) { return Parser{}.PrivateKey(s) }

// PublicKey decodes "base64(32)" or "ed25519:base64(32)" (Ed25519), or
// "ed25519+mldsa65:base64(Ed25519 ‖ ML-DSA-65)", each optionally with the "dev-" prefix.
// Anything else fails closed, and so does an Ed25519 part that is a small-order point or not
// canonically encoded (errWeakKey), and a development key unless p allows it.
func (p Parser) PublicKey(s string) (PublicKey, error) {
	alg, dev, raw, err := split(s)
	if err != nil {
		return PublicKey{}, err
	}
	if dev && !p.AllowDevelopment {
		return PublicKey{}, ErrDevelopmentKey
	}
	switch {
	case alg == Ed25519 && len(raw) == ed25519.PublicKeySize:
		if err := checkEd25519Point(raw); err != nil {
			return PublicKey{}, err
		}
		return PublicKey{ed: ed25519.PublicKey(raw), dev: dev}, nil
	case alg == HybridMLDSA65 && len(raw) == HybridPublicKeySize:
		if err := checkEd25519Point(raw[:ed25519.PublicKeySize]); err != nil {
			return PublicKey{}, err
		}
		ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw[ed25519.PublicKeySize:])
		if err != nil {
			return PublicKey{}, errKey
		}
		return PublicKey{ed: ed25519.PublicKey(raw[:ed25519.PublicKeySize]), ml: ml, dev: dev}, nil
	}
	return PublicKey{}, errKey
}

// PrivateKey is a signing key of one algorithm.
type PrivateKey struct {
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey // nil for Ed25519
	dev bool              // development material (see DevPrefix)
}

// Ed25519Private wraps an Ed25519 private key.
func Ed25519Private(priv ed25519.PrivateKey) PrivateKey { return PrivateKey{ed: priv} }

// PrivateKey decodes a seed: "base64(32)" or "ed25519:base64(32)" (Ed25519), or
// "ed25519+mldsa65:base64(Ed25519 seed ‖ ML-DSA seed)", each optionally with "dev-". A
// development seed fails unless p allows it.
func (p Parser) PrivateKey(s string) (PrivateKey, error) {
	alg, dev, raw, err := split(strings.TrimSpace(s))
	if err != nil {
		return PrivateKey{}, err
	}
	if dev && !p.AllowDevelopment {
		return PrivateKey{}, ErrDevelopmentKey
	}
	switch {
	case alg == Ed25519 && len(raw) == ed25519.SeedSize:
		return PrivateKey{ed: ed25519.NewKeyFromSeed(raw), dev: dev}, nil
	case alg == HybridMLDSA65 && len(raw) == hybridSeedSize:
		ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), raw[ed25519.SeedSize:])
		if err != nil {
			return PrivateKey{}, errKey
		}
		return PrivateKey{ed: ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize]), ml: ml, dev: dev}, nil
	}
	return PrivateKey{}, errKey
}

// GenerateKey creates a new production key of alg.
func GenerateKey(alg Alg) (PrivateKey, error) { return generate(alg, false) }

// GenerateDevKey creates a new development key of alg (the quick start's `surya dev init`).
func GenerateDevKey(alg Alg) (PrivateKey, error) { return generate(alg, true) }

func generate(alg Alg, dev bool) (PrivateKey, error) {
	seed := make([]byte, hybridSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return PrivateKey{}, err
	}
	switch alg {
	case Ed25519:
		seed = seed[:ed25519.SeedSize]
	case HybridMLDSA65:
	default:
		return PrivateKey{}, errKey
	}
	return Parser{AllowDevelopment: dev}.PrivateKey(encode(alg, dev, seed))
}

// Valid reports whether the key was built by a constructor in this package.
func (k PrivateKey) Valid() bool { return len(k.ed) == ed25519.PrivateKeySize }

// Seed encodes the key as configuration text (ParsePrivateKey's input).
func (k PrivateKey) Seed() string {
	raw := k.ed.Seed()
	if k.ml != nil {
		raw = append(raw, k.ml.Bytes()...)
	}
	return encode(k.Alg(), k.dev, raw)
}

// Dev reports whether the key is development material.
func (k PrivateKey) Dev() bool { return k.dev }

// Public returns the matching verifying key.
func (k PrivateKey) Public() PublicKey {
	p := PublicKey{ed: k.ed.Public().(ed25519.PublicKey), dev: k.dev}
	if k.ml != nil {
		p.ml = k.ml.PublicKey()
	}
	return p
}

// Alg reports the key's algorithm.
func (k PrivateKey) Alg() Alg { return k.Public().Alg() }

// Sign signs payload for kind under the key's algorithm.
func (k PrivateKey) Sign(kind string, payload []byte) []byte {
	msg := message(k.Alg(), k.dev, kind, payload)
	sig := ed25519.Sign(k.ed, msg)
	if k.ml == nil {
		return sig
	}
	ms, err := k.ml.Sign(nil, msg, nil)
	if err != nil { // crypto/mldsa fails only on invalid options, and none are passed
		panic("signing: ml-dsa: " + err.Error())
	}
	return append(sig, ms...)
}
