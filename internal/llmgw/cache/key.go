package cache

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"regexp"
	"slices"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Digest is a 32-byte HMAC/SHA-256 value.
type Digest [32]byte

// Scope is the deployment half of the partition: what code and policy produced an answer.
type Scope struct {
	CommitSHA     string // 40- or 64-hex commit of the deployed agent/gateway configuration
	PolicyVersion string // SHA-256 hex of the compiled authorization policy
}

var (
	hexCommit = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	hex64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ErrScope is returned when a partition cannot be derived safely.
var ErrScope = errors.New("cache: invalid partition scope")

// RoleScope is the canonical role set: sorted, de-duplicated, each role length-prefixed.
// Two principals share cache entries only if they hold exactly the same roles; a role name
// that contains a comma cannot pose as two roles.
func RoleScope(roles []string) string {
	r := slices.Clone(roles)
	slices.Sort(r)
	var b []byte
	for _, role := range slices.Compact(r) {
		b = lp(b, role)
	}
	return string(b)
}

// lp appends a 4-byte big-endian length prefix and the field, so no two field tuples can
// produce the same byte string.
func lp(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) // #nosec G115 -- inputs are bounded identifiers
	return append(b, s...)
}

// Partition derives HMAC-SHA256(secret, tenant || env || role_scope || commit_sha ||
// policy_version) for the verified principal. The secret is a 32-byte server key, so
// partitions cannot be computed or guessed by tenants.
func Partition(secret []byte, p tenancy.Principal, s Scope) (Digest, error) {
	if len(secret) < 32 {
		return Digest{}, ErrScope
	}
	if err := p.Validate(); err != nil {
		return Digest{}, ErrScope
	}
	if !hexCommit.MatchString(s.CommitSHA) || !hex64.MatchString(s.PolicyVersion) {
		return Digest{}, ErrScope
	}
	var msg []byte
	for _, f := range []string{"surya.cache.v1", p.TenantID, p.EnvironmentID, RoleScope(p.Roles), s.CommitSHA, s.PolicyVersion} {
		msg = lp(msg, f)
	}
	m := hmac.New(sha256.New, secret)
	m.Write(msg)
	var d Digest
	copy(d[:], m.Sum(nil))
	return d, nil
}

// Derive computes HMAC(partition, label || canonical input); used for entry, context and plan keys.
func Derive(partition Digest, label string, canonical []byte) Digest {
	m := hmac.New(sha256.New, partition[:])
	m.Write(lp(nil, label))
	m.Write(canonical)
	var d Digest
	copy(d[:], m.Sum(nil))
	return d
}
