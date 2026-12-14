package signing

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
)

// errWeakKey: an Ed25519 public key that is a small-order point or a non-canonical encoding.
// Against such a key a forged signature verifies for many messages, and the all-zero bytes a
// placeholder config ships with are one of them, so a forgotten placeholder must never load.
var errWeakKey = errors.New("signing: weak Ed25519 public key (small order or non-canonical; a placeholder?)")

// smallOrderY are the y-coordinates of the eight points of order dividing 8: 0, 1, p-1 and
// the two order-8 values. The sign of x does not change a point's order.
var smallOrderY = func() [][]byte {
	var out [][]byte
	for _, h := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		b, _ := hex.DecodeString(h)
		out = append(out, b)
	}
	return out
}()

var fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// checkEd25519Point refuses small-order points and encodings whose y is not reduced mod p.
func checkEd25519Point(raw []byte) error {
	y := bytes.Clone(raw)
	y[31] &= 0x7f // drop the sign of x
	for _, w := range smallOrderY {
		if bytes.Equal(y, w) {
			return errWeakKey
		}
	}
	be := make([]byte, len(y))
	for i, c := range y {
		be[len(y)-1-i] = c
	}
	if new(big.Int).SetBytes(be).Cmp(fieldP) >= 0 {
		return errWeakKey
	}
	return nil
}

// CheckEd25519 reports whether raw is an Ed25519 public key fit to trust: the right size, not
// a small-order point and canonically encoded. For keys used outside this package (A2A cards).
func CheckEd25519(raw []byte) error {
	if len(raw) != 32 {
		return errKey
	}
	return checkEd25519Point(raw)
}
