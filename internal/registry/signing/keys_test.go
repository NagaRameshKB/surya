package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func mustKey(t *testing.T, alg Alg) PrivateKey {
	t.Helper()
	k, err := GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestHybridRoundTrip(t *testing.T) {
	k := mustKey(t, HybridMLDSA65)
	if k.Alg() != HybridMLDSA65 || !k.Valid() {
		t.Fatalf("alg %s", k.Alg())
	}
	again, err := ParsePrivateKey(k.Seed())
	if err != nil || !again.Public().Equal(k.Public()) {
		t.Fatalf("seed round trip: %v", err)
	}
	pub, err := ParsePublicKey(k.Public().String())
	if err != nil || !pub.Equal(k.Public()) || !strings.HasPrefix(pub.String(), "ed25519+mldsa65:") {
		t.Fatalf("public round trip: %v", err)
	}
	sig := k.Sign("halt", []byte("payload"))
	if len(sig) != HybridSignatureSize {
		t.Fatalf("signature size %d", len(sig))
	}
	kr := Keyring{"halt:pq": pub}
	if err := kr.Verify("halt:pq", "halt", []byte("payload"), sig); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]error{
		"tampered payload": kr.Verify("halt:pq", "halt", []byte("payload!"), sig),
		"other kind":       kr.Verify("halt:pq", "bundle", []byte("payload"), sig),
		"truncated":        kr.Verify("halt:pq", "halt", []byte("payload"), sig[:len(sig)-1]),
	} {
		if !errors.Is(bad, ErrSignature) {
			t.Errorf("%s: %v", name, bad)
		}
	}
}

func TestHybridRequiresBothHalves(t *testing.T) {
	k := mustKey(t, HybridMLDSA65)
	kr := Keyring{"k": k.Public()}
	sig := k.Sign("bundle", []byte("d"))
	for _, at := range []int{0, ed25519.SignatureSize + 10} { // flip a byte in each half
		bad := bytes.Clone(sig)
		bad[at] ^= 1
		if kr.Verify("k", "bundle", []byte("d"), bad) == nil {
			t.Errorf("signature with a corrupted half at %d accepted", at)
		}
	}
}

func TestNoCrossAlgorithmReuse(t *testing.T) {
	k := mustKey(t, HybridMLDSA65)
	sig := k.Sign("halt", []byte("p"))
	// The Ed25519 half of a hybrid signature is not a valid plain Ed25519 signature.
	classical := Keyring{"k": Ed25519Public(k.Public().ed)}
	if classical.Verify("k", "halt", []byte("p"), sig[:ed25519.SignatureSize]) == nil {
		t.Error("stripped hybrid signature verified as Ed25519")
	}
	// A plain Ed25519 signature padded to hybrid size does not verify under the hybrid key.
	plain := Sign(k.ed, "halt", []byte("p"))
	padded := append(plain, make([]byte, HybridSignatureSize-len(plain))...)
	if (Keyring{"k": k.Public()}).Verify("k", "halt", []byte("p"), padded) == nil {
		t.Error("padded Ed25519 signature accepted by a hybrid key")
	}
}

func TestKeyringDecidesAlgorithm(t *testing.T) {
	ed := mustKey(t, Ed25519)
	hy := mustKey(t, HybridMLDSA65)
	kr := Keyring{"ed": ed.Public(), "hy": hy.Public()}
	if kr.Verify("ed", "tool", []byte("x"), ed.Sign("tool", []byte("x"))) != nil ||
		kr.Verify("hy", "tool", []byte("x"), hy.Sign("tool", []byte("x"))) != nil {
		t.Fatal("mixed keyring rejects valid signatures")
	}
	if kr.Verify("ed", "tool", []byte("x"), hy.Sign("tool", []byte("x"))) == nil {
		t.Error("hybrid signature accepted under the Ed25519 key id")
	}
	// The package-level Ed25519 Sign and the key method agree.
	if !bytes.Equal(Sign(ed.ed, "tool", []byte("x")), ed.Sign("tool", []byte("x"))) {
		t.Error("Sign and PrivateKey.Sign differ for Ed25519")
	}
	if ed.Public().Equal(hy.Public()) || Ed25519Public(hy.Public().ed).Equal(hy.Public()) {
		t.Error("Equal ignores the algorithm")
	}
}

func TestParseKeys(t *testing.T) {
	ed := mustKey(t, Ed25519)
	b64 := base64.StdEncoding.EncodeToString
	if p, err := ParsePublicKey("ed25519:" + ed.Public().String()); err != nil || !p.Equal(ed.Public()) {
		t.Errorf("explicit ed25519 prefix: %v", err)
	}
	if k, err := ParsePrivateKey("ed25519:" + ed.Seed() + "\n"); err != nil || !k.Public().Equal(ed.Public()) {
		t.Errorf("explicit ed25519 seed: %v", err)
	}
	for _, bad := range []string{
		"", "!!", b64(make([]byte, 31)), "rsa:" + b64(make([]byte, 32)), "mldsa65:" + b64(make([]byte, 1952)),
		"ed25519+mldsa65:" + b64(make([]byte, 32)), "ed25519+mldsa65:" + b64(make([]byte, HybridPublicKeySize-1)),
		"ed25519+mldsa65:!!",
	} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("public %q accepted", bad[:min(len(bad), 24)])
		}
		if _, err := ParsePrivateKey(bad); err == nil {
			t.Errorf("private %q accepted", bad[:min(len(bad), 24)])
		}
	}
	if _, err := GenerateKey("rsa"); err == nil {
		t.Error("unknown algorithm generated")
	}
	if (PrivateKey{}).Valid() {
		t.Error("zero key valid")
	}
	if (Keyring{"z": PublicKey{}}).Verify("z", "tool", nil, make([]byte, 64)) == nil {
		t.Error("zero public key verified")
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, alg := range []Alg{Ed25519, HybridMLDSA65} {
		k, _ := GenerateKey(alg)
		kr := Keyring{"k": k.Public()}
		sig := k.Sign("halt", []byte("payload"))
		b.Run(string(alg), func(b *testing.B) {
			for b.Loop() {
				if kr.Verify("k", "halt", []byte("payload"), sig) != nil {
					b.Fatal("verify")
				}
			}
		})
	}
}

func TestSignatureLengthIsExact(t *testing.T) {
	ed := mustKey(t, Ed25519)
	hy := mustKey(t, HybridMLDSA65)
	kr := Keyring{"ed": ed.Public(), "hy": hy.Public()}
	edSig := ed.Sign("bundle", []byte("d"))
	if kr.Verify("ed", "bundle", []byte("d"), append(edSig, 0)) == nil {
		t.Error("Ed25519 signature with trailing bytes accepted")
	}
	for _, short := range [][]byte{nil, make([]byte, 10), make([]byte, ed25519.SignatureSize)} {
		if kr.Verify("hy", "bundle", []byte("d"), short) == nil {
			t.Errorf("%d-byte signature accepted by a hybrid key", len(short))
		}
	}
}

// Small-order points and non-canonical encodings are refused for Ed25519 and for the
// Ed25519 half of a hybrid key: against them forgeries verify (placeholder keys advisory).
func TestWeakEd25519KeysAreRefused(t *testing.T) {
	hybrid, err := GenerateKey(HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	hraw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(hybrid.Public().String(), string(HybridMLDSA65)+":"))
	for _, y := range smallOrderY {
		for _, sign := range []byte{0, 0x80} {
			k := bytes.Clone(y)
			k[31] |= sign
			if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(k)); !errors.Is(err, errWeakKey) {
				t.Errorf("small-order %x accepted: %v", k, err)
			}
			h := append(bytes.Clone(k), hraw[32:]...)
			if _, err := ParsePublicKey(string(HybridMLDSA65) + ":" + base64.StdEncoding.EncodeToString(h)); !errors.Is(err, errWeakKey) {
				t.Errorf("hybrid with small-order %x accepted: %v", k, err)
			}
		}
	}
	// y = p and y = p+1 are non-canonical encodings of small-order points; y = 2^255-1 too.
	for _, low := range []byte{0xed, 0xee, 0xff} {
		k := bytes.Repeat([]byte{0xff}, 32)
		k[0], k[31] = low, 0x7f
		if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(k)); !errors.Is(err, errWeakKey) {
			t.Errorf("non-canonical %x accepted: %v", k, err)
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pub)); err != nil {
		t.Fatalf("real key refused: %v", err)
	}
	if _, err := ParsePublicKey(hybrid.Public().String()); err != nil {
		t.Fatalf("real hybrid key refused: %v", err)
	}
}

func TestCheckEd25519(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := CheckEd25519(pub); err != nil {
		t.Fatal(err)
	}
	if err := CheckEd25519(pub[:31]); err == nil {
		t.Fatal("short key accepted")
	}
	if err := CheckEd25519(make([]byte, 32)); !errors.Is(err, errWeakKey) {
		t.Fatalf("zero key: %v", err)
	}
}
