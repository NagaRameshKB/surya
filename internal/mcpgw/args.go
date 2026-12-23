package mcpgw

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/NagaRameshKB/surya/internal/audit"
)

// validateArgs checks arguments against the signed input schema and returns their
// canonical encoding (the bytes that are hashed, approved and forwarded).
func validateArgs(schema, args json.RawMessage) (json.RawMessage, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(args))
	if err != nil {
		return nil, err
	}
	if _, ok := doc.(map[string]any); !ok {
		return nil, fmt.Errorf("arguments must be an object")
	}
	sdoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource("input.json", sdoc); err != nil {
		return nil, err
	}
	s, err := c.Compile("input.json")
	if err != nil {
		return nil, err
	}
	if err := s.Validate(doc); err != nil {
		return nil, err
	}
	// Canonicalise the validated document itself (numbers kept as their literals), so the
	// bytes approved and forwarded are exactly what the schema saw: no float64 rounding.
	canon, err := audit.Canonical(doc)
	return json.RawMessage(canon), err
}
