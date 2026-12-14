package mcpgw

import (
	"encoding/json"
	"testing"
)

// The bytes that are hashed, approved and forwarded are the arguments the schema validated:
// a large integer is never rounded through float64 (argument coercion advisory, L3).
func TestValidatedArgumentsAreForwardedExactly(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"amount":{"type":"integer","maximum":9007199254740993}}}`)
	canon, err := validateArgs(schema, json.RawMessage(`{"amount":9007199254740993,"note":"a<b"}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(canon) != `{"amount":9007199254740993,"note":"a<b"}` {
		t.Fatalf("canonical arguments changed: %s", canon)
	}
	if _, err := validateArgs(schema, json.RawMessage(`{"amount":9007199254740994}`)); err == nil {
		t.Fatal("value above the schema maximum accepted")
	}
}
