package hitl

import (
	"encoding/json"

	"github.com/NagaRameshKB/surya/internal/telemetry"
)

// MaxPreview bounds the stored argument preview (the column's CHECK matches).
const MaxPreview = 8192

// Preview is what the reviewer sees of a gated call's arguments: the JSON object with every
// string value PII/secret-redacted. Non-objects and oversized arguments are replaced by a
// marker; the reviewer then decides on the digest and the run's context alone.
func Preview(args []byte) string {
	var m map[string]any
	if len(args) == 0 || json.Unmarshal(args, &m) != nil || m == nil {
		return `{}`
	}
	b, err := json.Marshal(telemetry.RedactMap(m))
	if err != nil || len(b) > MaxPreview {
		return `{"_omitted":"arguments larger than 8 KiB; review by digest"}`
	}
	return string(b)
}
