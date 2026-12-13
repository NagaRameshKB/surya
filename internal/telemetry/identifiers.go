package telemetry

import (
	"regexp"
	"strings"
)

// Identifiers that look like digit runs to the PII rules but are not personal data: canonical
// UUIDs (run, tenant and environment ids) and long hex digests. Without this the phone rule
// matched digit groups inside ids (e.g. "4790-8314-512" in a run id) and the audit ledger stored
// a mangled run_id. They are set aside before the rules run and put back afterwards.
var identifier = regexp.MustCompile(
	`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b|\b[0-9a-fA-F]*[a-fA-F][0-9a-fA-F]*\b`)

// protect replaces identifiers with placeholders no rule matches and returns a function that
// restores them. A string that already holds NUL is not protected, so the rules see all of it
// (the safe direction: more redaction, never less).
func protect(s string) (string, func(string) string) {
	if strings.ContainsRune(s, 0) {
		return s, func(r string) string { return r }
	}
	var ids []string
	out := identifier.ReplaceAllStringFunc(s, func(m string) string {
		if !strings.Contains(m, "-") && len(m) < 32 {
			return m // only UUIDs and hex digests of 32+ characters are identifiers
		}
		ids = append(ids, m)
		return placeholder(len(ids) - 1)
	})
	if len(ids) == 0 {
		return s, func(r string) string { return r }
	}
	return out, func(r string) string {
		for i := len(ids) - 1; i >= 0; i-- {
			r = strings.Replace(r, placeholder(i), ids[i], 1)
		}
		return r
	}
}

// placeholder encodes i in lowercase letters between NULs: no digits, no '@', no uppercase.
func placeholder(i int) string {
	b := []byte{0, 'i', 'd'}
	for {
		b = append(b, byte('a'+i%26))
		i /= 26
		if i == 0 {
			break
		}
	}
	return string(append(b, 0))
}
