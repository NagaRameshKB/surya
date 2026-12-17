package telemetry

import (
	"regexp"
	"strings"
)

// Redaction placeholders. They are stable so that tests and downstream parsers can rely on them.
const (
	RedEmail  = "[REDACTED:EMAIL]"
	RedCard   = "[REDACTED:CARD]"
	RedPhone  = "[REDACTED:PHONE]"
	RedIPv4   = "[REDACTED:IPV4]"
	RedAadhar = "[REDACTED:AADHAAR]"
	RedPAN    = "[REDACTED:PAN]"
	RedSSN    = "[REDACTED:SSN]"
	RedSecret = "[REDACTED:SECRET]"
	RedIBAN   = "[REDACTED:IBAN]"
)

type rule struct {
	re    *regexp.Regexp
	repl  string
	check func(match string) bool // optional validator; nil means always redact
}

// Order matters: secrets and emails run on the whole string, before identifiers are set
// aside; the structured identifiers (idRules) and generic digit patterns (digitRules) after.
var rules = []rule{
	{re: regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]{16,}`), repl: "Bearer " + RedSecret},
	{re: regexp.MustCompile(`\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b`), repl: RedSecret},
	{re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), repl: RedSecret},
	{re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), repl: RedSecret},
	{re: regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`), repl: RedEmail},
}

// idRules run after identifiers are set aside: an uppercase UUID or digest is otherwise taken
// for an IBAN or a PAN.
var idRules = []rule{
	{re: regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`), repl: RedIBAN},
	{re: regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`), repl: RedPAN},
}

// digitRules run after identifiers (UUIDs, hex digests) are set aside, so digit groups inside
// an id are never taken for a phone, card or Aadhaar number. Secrets above run first, on the
// whole string, so a hex-looking secret is still caught by its prefix rule.
var digitRules = []rule{
	{re: regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), repl: RedCard, check: luhnDigits},
	{re: regexp.MustCompile(`\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`), repl: RedAadhar, check: verhoeffDigits},
	{re: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), repl: RedSSN},
	{re: regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`), repl: RedIPv4},
	{re: regexp.MustCompile(`(?:\+\d{1,3}[ .-]?)?(?:\(\d{2,4}\)[ .-]?)?\d{2,5}(?:[ .-]\d{2,5}){0,3}`), repl: RedPhone, check: phoneDigits},
	// Unseparated numbers (issue #45): E.164 "+" and 10-13 digits; 10 digits starting 2-9
	// (NANP area codes and Indian mobiles); "0" trunk prefix + 10 digits starting 2-9. Runs of
	// 10 or 13 digits starting with 1 are left alone: they are Unix timestamps (s, ms) until 2033.
	{re: regexp.MustCompile(`(?:\+\d{10,13}|\b0?[2-9]\d{9})\b`), repl: RedPhone},
}

// Redact replaces personal data and credentials in s. It is applied to every log line and
// audit payload string the gateway emits; prompts themselves are only ever logged as digests.
func Redact(s string) string {
	s = apply(rules, s)
	s, restore := protect(s)
	return restore(apply(digitRules, apply(idRules, s)))
}

func apply(rs []rule, s string) string {
	for _, r := range rs {
		if r.check == nil {
			s = r.re.ReplaceAllString(s, r.repl)
			continue
		}
		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			if r.check(m) {
				return r.repl
			}
			return m
		})
	}
	return s
}

// RedactMap returns a copy of m with every string value (recursively) redacted.
func RedactMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = redactAny(v)
	}
	return out
}

func redactAny(v any) any {
	switch t := v.(type) {
	case string:
		return Redact(t)
	case map[string]any:
		return RedactMap(t)
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = redactAny(x)
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, x := range t {
			out[i] = Redact(x)
		}
		return out
	}
	return v
}

func digitsOf(s string) []int {
	d := make([]int, 0, len(s))
	for _, c := range s {
		if c >= '0' && c <= '9' {
			d = append(d, int(c-'0'))
		}
	}
	return d
}

// phoneDigits accepts 10-13 digit numbers (national and E.164 lengths).
func phoneDigits(s string) bool {
	n := len(digitsOf(s))
	return n >= 10 && n <= 13
}

func luhnDigits(s string) bool {
	d := digitsOf(s)
	if len(d) < 13 || len(d) > 19 {
		return false
	}
	sum := 0
	for i := range d {
		v := d[len(d)-1-i]
		if i%2 == 1 {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum%10 == 0
}

var (
	verhoeffD = [10][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 2, 3, 4, 0, 6, 7, 8, 9, 5},
		{2, 3, 4, 0, 1, 7, 8, 9, 5, 6},
		{3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8},
		{5, 9, 8, 7, 6, 0, 4, 3, 2, 1},
		{6, 5, 9, 8, 7, 1, 0, 4, 3, 2},
		{7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4},
		{9, 8, 7, 6, 5, 4, 3, 2, 1, 0},
	}
	verhoeffP = [8][10]int{
		{0, 1, 2, 3, 4, 5, 6, 7, 8, 9},
		{1, 5, 7, 6, 2, 8, 3, 0, 9, 4},
		{5, 8, 0, 3, 7, 9, 6, 1, 4, 2},
		{8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0},
		{4, 2, 8, 6, 5, 7, 3, 9, 0, 1},
		{2, 7, 9, 3, 8, 0, 6, 4, 1, 5},
		{7, 0, 4, 6, 9, 1, 3, 2, 5, 8},
	}
)

// verhoeffDigits validates the Aadhaar check digit (Verhoeff), cutting false positives on
// arbitrary 12-digit numbers.
func verhoeffDigits(s string) bool {
	d := digitsOf(strings.TrimSpace(s))
	if len(d) != 12 {
		return false
	}
	c := 0
	for i := range d {
		c = verhoeffD[c][verhoeffP[i%8][d[len(d)-1-i]]]
	}
	return c == 0
}
