package hitl

import (
	"encoding/json"

	"github.com/NagaRameshKB/surya/internal/telemetry"
)

// MaxPreview bounds the stored arguments and their preview (the columns' CHECKs match).
// A gated call whose arguments are larger is refused (ErrTooLarge): a reviewer must be able
// to see everything they approve.
const MaxPreview = 8192

// Preview is what a principal without hitl.decide sees of a gated call's arguments: the JSON
// object with every string value PII/secret-redacted. Non-objects and oversized arguments are
// replaced by a marker. Reviewers are shown the stored arguments instead (see review).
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
