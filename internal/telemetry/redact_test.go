package telemetry

import (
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
