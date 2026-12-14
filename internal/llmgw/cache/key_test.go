package cache

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

var (
	testSecret = bytes.Repeat([]byte{7}, 32)
	testScope  = Scope{CommitSHA: strings.Repeat("a", 40), PolicyVersion: strings.Repeat("b", 64)}
)

func princ(tenant, env string, roles ...string) tenancy.Principal {
	return tenancy.Principal{
		Issuer: "https://idp", Subject: "u", TenantID: tenant, EnvironmentID: env,
		EnvKind: "dev", Roles: roles,
	}
}

const (
	t1 = "11111111-1111-1111-1111-111111111111"
	t2 = "22222222-2222-2222-2222-222222222222"
	e1 = "33333333-3333-3333-3333-333333333333"
	e2 = "44444444-4444-4444-4444-444444444444"
)

// Every partition input changes the key; role order and duplicates do not.
func TestPartitionCoversEveryField(t *testing.T) {
	base, err := Partition(testSecret, princ(t1, e1, "developer", "viewer"), testScope)
	if err != nil {
		t.Fatal(err)
	}
	same, _ := Partition(testSecret, princ(t1, e1, "viewer", "developer", "viewer"), testScope)
	if same != base {
		t.Fatal("role order/duplicates must not change the partition")
	}
	variants := map[string]func() (Digest, error){
		"tenant": func() (Digest, error) { return Partition(testSecret, princ(t2, e1, "developer", "viewer"), testScope) },
		"env":    func() (Digest, error) { return Partition(testSecret, princ(t1, e2, "developer", "viewer"), testScope) },
		"roles":  func() (Digest, error) { return Partition(testSecret, princ(t1, e1, "developer"), testScope) },
		"commit": func() (Digest, error) {
			return Partition(testSecret, princ(t1, e1, "developer", "viewer"), Scope{strings.Repeat("c", 40), testScope.PolicyVersion})
		},
		"policy": func() (Digest, error) {
			return Partition(testSecret, princ(t1, e1, "developer", "viewer"), Scope{testScope.CommitSHA, strings.Repeat("d", 64)})
		},
		"secret": func() (Digest, error) {
			return Partition(bytes.Repeat([]byte{8}, 32), princ(t1, e1, "developer", "viewer"), testScope)
		},
	}
	for name, f := range variants {
		d, err := f()
		if err != nil || d == base {
			t.Errorf("%s: partition unchanged (err %v)", name, err)
		}
	}
}

func TestPartitionFailsClosed(t *testing.T) {
	bad := []struct {
		secret []byte
		p      tenancy.Principal
		s      Scope
	}{
		{testSecret[:16], princ(t1, e1), testScope},
		{testSecret, princ("not-a-uuid", e1), testScope},
		{testSecret, princ(t1, e1), Scope{"HEAD", testScope.PolicyVersion}},
		{testSecret, princ(t1, e1), Scope{testScope.CommitSHA, ""}},
	}
	for i, b := range bad {
		if _, err := Partition(b.secret, b.p, b.s); !errors.Is(err, ErrScope) {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestLengthPrefixPreventsAmbiguity(t *testing.T) {
	if string(lp(lp(nil, "ab"), "c")) == string(lp(lp(nil, "a"), "bc")) {
		t.Fatal("field boundaries are ambiguous")
	}
	p, _ := Partition(testSecret, princ(t1, e1), testScope)
	if Derive(p, "entry", []byte("x")) == Derive(p, "plan", []byte("x")) {
		t.Fatal("labels must separate key spaces")
	}
}

func TestSealOpen(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	n, ct, err := seal(key, []byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := open(key, n, ct, []byte("aad")); err != nil || string(pt) != "secret" {
		t.Fatalf("roundtrip %q %v", pt, err)
	}
	if _, err := open(key, n, ct, []byte("other")); err == nil {
		t.Fatal("AAD not bound")
	}
	if _, err := open(key, n[:5], ct, []byte("aad")); err == nil {
		t.Fatal("short nonce accepted")
	}
	if _, _, err := seal(key[:5], nil, nil); !errors.Is(err, ErrKey) {
		t.Fatal("short key accepted")
	}
	if _, err := open(key[:5], n, ct, nil); !errors.Is(err, ErrKey) {
		t.Fatal("short key accepted on open")
	}
}

func TestVectorLiteral(t *testing.T) {
	v := make([]float32, Dims)
	v[0] = 0.5
	s, ok := vectorLiteral(v)
	if !ok || !strings.HasPrefix(s, "[0.5,0,") {
		t.Fatalf("%q %v", s[:10], ok)
	}
	if _, ok := vectorLiteral(v[:3]); ok {
		t.Fatal("wrong dims accepted")
	}
	v[1] = float32(nan())
	if _, ok := vectorLiteral(v); ok {
		t.Fatal("NaN accepted")
	}
}

func nan() float64 { z := 0.0; return z / z }

// A role name with a comma cannot pose as two roles in the cache partition (L5).
func TestRoleScopeHasNoCommaCollision(t *testing.T) {
	if RoleScope([]string{"developer,operator"}) == RoleScope([]string{"developer", "operator"}) {
		t.Fatal("role scopes collide")
	}
	if RoleScope([]string{"b", "a", "a"}) != RoleScope([]string{"a", "b"}) {
		t.Fatal("role scope is not canonical")
	}
}
