package mcpgw

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestParamHeaderValues(t *testing.T) {
	schema := json.RawMessage(`{"properties":{"s":{"type":"string","x-mcp-header":"S"},
		"n":{"type":"integer","x-mcp-header":"N"},"b":{"type":"boolean","x-mcp-header":"B"},
		"o":{"type":"object","properties":{"in":{"type":"string","x-mcp-header":"In"}}}}}`)
	for args, want := range map[string]string{
		`{"s":"us-west1","n":-7,"b":true,"o":{"in":"x"}}`: `map[Mcp-Param-B:true Mcp-Param-In:x Mcp-Param-N:-7 Mcp-Param-S:us-west1]`,
		`{"s":null,"b":false,"o":{}}`:                     `map[Mcp-Param-B:false]`,
		`{"n":42.0}`:                                      `map[Mcp-Param-N:42]`,
		`{"n":9007199254740991}`:                          `map[Mcp-Param-N:9007199254740991]`,
		// The specification's own encoding examples, then a header injection attempt.
		`{"s":"Hello, 世界"}`:            `map[Mcp-Param-S:=?base64?SGVsbG8sIOS4lueVjA==?=]`,
		`{"s":" padded "}`:             `map[Mcp-Param-S:=?base64?IHBhZGRlZCA=?=]`,
		`{"s":"line1\nline2"}`:         `map[Mcp-Param-S:=?base64?bGluZTEKbGluZTI=?=]`,
		`{"s":"=?base64?literal?="}`:   `map[Mcp-Param-S:=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=]`,
		`{"s":"a\r\nX-Admin: 1"}`:      `map[Mcp-Param-S:=?base64?YQ0KWC1BZG1pbjogMQ==?=]`,
		`{"s":"","o":{"in":"\u007f"}}`: `map[Mcp-Param-In:=?base64?fw==?= Mcp-Param-S:]`,
	} {
		got, err := paramHeaders(schema, json.RawMessage(args))
		if err != nil || fmt.Sprint(got) != want {
			t.Errorf("%s: %v %v, want %s", args, got, err, want)
		}
	}
	for _, args := range []string{`{"n":9007199254740992}`, `{"n":1.5}`, `{"n":1e400}`, `{"s":["x"]}`, `{`} {
		if got, err := paramHeaders(schema, json.RawMessage(args)); err == nil {
			t.Errorf("%s accepted: %v", args, got)
		}
	}
	if got, err := paramHeaders(json.RawMessage(`{"type":"object"}`), json.RawMessage(`{"s":"x"}`)); got != nil || err != nil {
		t.Fatalf("headers without an annotation: %v %v", got, err)
	}
	if _, err := paramHeaders(json.RawMessage(`{"x-mcp-header":"A"}`), json.RawMessage(`{}`)); err == nil {
		t.Fatal("invalid annotation accepted")
	}
}
