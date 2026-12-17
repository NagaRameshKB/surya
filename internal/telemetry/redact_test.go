package telemetry

import (
	"fmt"
	"strings"
	"testing"
)

// verhoeffAppend returns digits11 followed by its Verhoeff check digit.
func verhoeffAppend(digits11 string) string {
	inv := [10]int{0, 4, 3, 2, 1, 5, 6, 7, 8, 9}
	d := digitsOf(digits11)
	c := 0
	for i := range d {
		c = verhoeffD[c][verhoeffP[(i+1)%8][d[len(d)-1-i]]]
	}
	return digits11 + string(rune('0'+inv[c]))
}

func TestRedactCorpus(t *testing.T) {
	aadhaar := verhoeffAppend("23456789012")
	cases := []struct{ in, want string }{
		{"mail ravi.k@example.co.in now", "mail " + RedEmail + " now"},
		{"card 4111 1111 1111 1111 ok", "card " + RedCard + " ok"},
		{"card 4111-1111-1111-1111", "card " + RedCard},
		{"aadhaar " + aadhaar[:4] + " " + aadhaar[4:8] + " " + aadhaar[8:], "aadhaar " + RedAadhar},
		{"pan ABCDE1234F", "pan " + RedPAN},
		{"ssn 123-45-6789", "ssn " + RedSSN},
		{"from 10.20.30.40", "from " + RedIPv4},
		{"call +91 98765 43210", "call " + RedPhone},
		{"call (415) 555-0134", "call " + RedPhone},
		{"call 9876543210 now", "call " + RedPhone + " now"}, // issue #45: no separators
		{"call +919876543210", "call " + RedPhone},
		{"call +14155550134.", "call " + RedPhone + "."},
		{"call 09876543210", "call " + RedPhone},
		{"phone=4155550134&x=1", "phone=" + RedPhone + "&x=1"},
		{"Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", "Authorization: Bearer " + RedSecret},
		{"key sk-abcdefghijklmnop1234", "key " + RedSecret},
		{"aws " + "AKIA" + "ABCDEFGHIJKLMNOP", "aws " + RedSecret}, // split so secret scanners see no literal key
		{"jwt eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0x.c2lnbmF0dXJlc2ln", "jwt " + RedSecret},
		{"iban GB82 WEST 1234 5698 7654 32", "iban " + RedIBAN},
	}
	for _, c := range cases {
		if got := Redact(c.in); got != c.want {
			t.Errorf("Redact(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestRedactLeavesNonPII(t *testing.T) {
	keep := []string{
		"order 4111 1111 1111 1112 failed", // Luhn-invalid card-length number
		"version 1.2.3 released",
		"latency 250 ms at p99",
		"ticket SR-20231 opened",
	}
	// Unix timestamps in seconds and milliseconds, and other long digit runs, are not phones.
	for _, s := range []string{
		"at 1765432100 done", "ts=1765432100123", "seq 12345678901234", "n 0123456789",
		"id_9876543210", "sha256 9876543210987654321098765432109876543210987654321098765432109f",
	} {
		if got := Redact(s); got != s {
			t.Errorf("over-redacted %q -> %q", s, got)
		}
	}
	for _, s := range keep {
		if got := Redact(s); strings.Contains(got, "[REDACTED:CARD]") || strings.Contains(got, "[REDACTED:IPV4]") {
			t.Errorf("over-redacted %q -> %q", s, got)
		}
	}
	if verhoeffDigits("234567890123") && verhoeffDigits("234567890124") {
		t.Fatal("verhoeff accepts two different check digits")
	}
	if luhnDigits("1234") {
		t.Fatal("short numbers must not be cards")
	}
}

func TestRedactMapRecursive(t *testing.T) {
	in := map[string]any{
		"user":  "a@b.io",
		"n":     3,
		"inner": map[string]any{"ip": "192.168.1.9"},
		"list":  []any{"x@y.org", 1},
		"strs":  []string{"10.0.0.1"},
	}
	out := RedactMap(in)
	if out["user"] != RedEmail || out["n"] != 3 {
		t.Fatalf("top level: %v", out)
	}
	if out["inner"].(map[string]any)["ip"] != RedIPv4 {
		t.Fatalf("nested: %v", out)
	}
	if out["list"].([]any)[0] != RedEmail || out["strs"].([]string)[0] != RedIPv4 {
		t.Fatalf("slices: %v", out)
	}
	if in["user"] != "a@b.io" {
		t.Fatal("input mutated")
	}
}

// Run and tenant ids are UUIDs; digit groups inside them must never be taken for PII. This
// run id lost "4790-8314-512" to the phone rule and broke the audit lookup in TestHaltRun.
func TestRedactKeepsIdentifiers(t *testing.T) {
	keep := []string{
		"39e808d6-edb5-4790-8314-512e0a35c5b0",
		"run 2e33786a-76f5-4123-9876-543210fedcba halted",
		"sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"digest e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ok",
	}
	for _, s := range keep {
		if got := Redact(s); got != s {
			t.Errorf("identifier changed: %q -> %q", s, got)
		}
	}
	// PII next to an id is still redacted, and the id survives.
	in := "run 39e808d6-edb5-4790-8314-512e0a35c5b0 for +91 98765 43210 at 10.1.2.3"
	got := Redact(in)
	for _, want := range []string{"39e808d6-edb5-4790-8314-512e0a35c5b0", RedPhone, RedIPv4} {
		if !strings.Contains(got, want) {
			t.Errorf("Redact(%q) = %q, missing %q", in, got, want)
		}
	}
	// A secret made of hex is still caught by its prefix rule (secret rules run first).
	if got := Redact("key sk-0123456789abcdef0123456789abcdef0123"); strings.Contains(got, "0123456789abcdef") {
		t.Errorf("hex secret leaked: %q", got)
	}
	// NUL in the input can neither hide PII nor forge a placeholder.
	if got := Redact("\x00 call 98765 43210 \x00ida\x00"); !strings.Contains(got, RedPhone) || strings.ContainsRune(got, 0) {
		t.Errorf("NUL input: %q", got)
	}
	// Many ids in one string are all restored in place.
	var b strings.Builder
	for i := range 30 {
		fmt.Fprintf(&b, "%08x-edb5-4790-8314-512e0a35c5b0 ", i)
	}
	if got := Redact(b.String()); got != b.String() {
		t.Errorf("multi-id string changed:\n%q\n%q", b.String(), got)
	}
}
