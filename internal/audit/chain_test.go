package audit

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const tenant = "11111111-1111-4111-8111-111111111111"

// chain builds n valid records the way the database trigger does.
func chain(n int) []Record {
	var out []Record
	prev := GenesisHash
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 123456000, time.UTC)
	for i := 1; i <= n; i++ {
		r := Record{
			TenantID: tenant, Seq: int64(i), OccurredAt: t0.Add(time.Duration(i) * time.Second),
			EventType: "test.event", Actor: "https://idp#alice", Payload: `{"i":` + string(rune('0'+i)) + `}`,
			PrevHash: prev,
		}
		r.Hash = ComputeHash(r)
		prev = r.Hash
		out = append(out, r)
	}
	return out
}

func verifyAll(rs []Record, anchor *Head) (Head, error) {
	v := NewVerifier(tenant, anchor)
	for _, r := range rs {
		if err := v.Next(r); err != nil {
			return Head{}, err
		}
	}
	return v.Finish()
}

func TestVerifyValidChain(t *testing.T) {
	rs := chain(5)
	h, err := verifyAll(rs, &Head{Seq: 3, Hash: rs[2].Hash})
	if err != nil || h.Seq != 5 || h.Hash != rs[4].Hash {
		t.Fatalf("valid chain rejected: %v %v", h, err)
	}
	v := NewVerifier(tenant, nil)
	if _, err := v.Finish(); err != nil || v.Count() != 0 {
		t.Fatal("empty chain without anchor is valid")
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	mutations := map[string]func([]Record) []Record{
		"payload edited":    func(r []Record) []Record { r[2].Payload = `{"i":9}`; return r },
		"actor edited":      func(r []Record) []Record { r[1].Actor = "https://idp#mallory"; return r },
		"time edited":       func(r []Record) []Record { r[1].OccurredAt = r[1].OccurredAt.Add(time.Microsecond); return r },
		"env edited":        func(r []Record) []Record { r[0].EnvironmentID = "x"; return r },
		"record deleted":    func(r []Record) []Record { return append(r[:2], r[3:]...) },
		"records reordered": func(r []Record) []Record { r[1], r[2] = r[2], r[1]; return r },
		"relinked forgery": func(r []Record) []Record {
			r[2].Payload = `{"i":9}`
			r[2].Hash = ComputeHash(r[2]) // attacker recomputes this link only
			return r
		},
		"foreign tenant": func(r []Record) []Record { r[0].TenantID = "other"; return r },
		"bad genesis":    func(r []Record) []Record { r[0].PrevHash = strings.Repeat("1", 64); return r },
	}
	for name, m := range mutations {
		if _, err := verifyAll(m(chain(5)), nil); !errors.Is(err, ErrTampered) {
			t.Errorf("%s: not detected (%v)", name, err)
		}
	}
}

func TestAnchorDetectsTruncationAndRewrite(t *testing.T) {
	full := chain(5)
	anchor := &Head{Seq: 5, Hash: full[4].Hash}
	if _, err := verifyAll(chain(5)[:3], anchor); !errors.Is(err, ErrTampered) {
		t.Error("tail truncation not detected with anchor")
	}
	// Whole-chain rewrite: every link recomputed consistently, but the anchor no longer matches.
	rewritten := chain(5)
	rewritten[0].Payload = `{"i":0}`
	prev := GenesisHash
	for i := range rewritten {
		rewritten[i].PrevHash = prev
		rewritten[i].Hash = ComputeHash(rewritten[i])
		prev = rewritten[i].Hash
	}
	if _, err := verifyAll(rewritten, nil); err != nil {
		t.Fatalf("self-consistent rewrite passes without anchor (expected): %v", err)
	}
	if _, err := verifyAll(rewritten, anchor); !errors.Is(err, ErrTampered) {
		t.Error("whole-chain rewrite not detected with anchor")
	}
}

func TestParseHead(t *testing.T) {
	h := strings.Repeat("ab", 32)
	got, err := ParseHead("7:" + strings.ToUpper(h))
	if err != nil || got.Seq != 7 || got.Hash != h || got.String() != "7:"+h {
		t.Fatalf("ParseHead: %v %v", got, err)
	}
	for _, bad := range []string{"", "7", "0:" + h, "x:" + h, "7:abc", "7:" + strings.Repeat("zz", 32)} {
		if _, err := ParseHead(bad); err == nil {
			t.Errorf("ParseHead(%q) should fail", bad)
		}
	}
}

func TestCanonical(t *testing.T) {
	s, err := Canonical(map[string]any{"b": 1, "a": "<x>", "c": []any{true, nil}})
	if err != nil || s != `{"a":"<x>","b":1,"c":[true,null]}` {
		t.Fatalf("Canonical = %s, %v", s, err)
	}
	if _, err := Canonical(map[string]any{"f": func() {}}); err == nil {
		t.Error("unencodable payload must fail")
	}
}
