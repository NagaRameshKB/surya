package telemetry

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
)

// Redaction never alters an identifier: random UUIDs, upper or lower case, beside PII and
// after a NUL, come back byte for byte (identifier redaction advisory, L1).
func TestRedactionNeverAltersUUIDs(t *testing.T) {
	for i := range 5000 {
		var b [16]byte
		_, _ = rand.Read(b[:])
		id := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
		if i%2 == 1 {
			id = strings.ToUpper(id)
		}
		for _, s := range []string{
			"run " + id + " for ops@example.com",
			"\x00 " + id + " call 98765 43210",
			id,
		} {
			if got := Redact(s); !strings.Contains(got, id) {
				t.Fatalf("identifier altered: %q -> %q", s, got)
			}
		}
	}
}
