package tools_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
)

func TestHeaderParamsOfNestedProperties(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{
		"x-mcp-header":{"type":"string"},
		"region":{"type":"string","x-mcp-header":"Region","enum":["x-mcp-header"]},
		"opts":{"type":"object","properties":{"n":{"type":"integer","x-mcp-header":"Count"}}},
		"dry":{"type":"boolean","x-mcp-header":"Dry-Run"}}}`)
	got, err := tools.HeaderParams(schema)
	if err != nil || fmt.Sprint(got) != "[{Dry-Run [dry] boolean} {Count [opts n] integer} {Region [region] string}]" {
		t.Fatalf("%v %v", got, err)
	}
	clean := tools.WithoutHeaderParams(schema)
	if left, err := tools.HeaderParams(clean); err != nil || len(left) != 0 || !strings.Contains(string(clean), `"x-mcp-header":{"type":"string"}`) {
		t.Fatalf("annotations left (or the property of that name lost): %s", clean)
	}
	plain := json.RawMessage(`{ "type" : "object" }`)
	if string(tools.WithoutHeaderParams(plain)) != string(plain) || string(tools.WithoutHeaderParams(json.RawMessage(`{`))) != `{` {
		t.Fatal("schema without annotations changed")
	}
}

func TestInvalidHeaderAnnotationsRefused(t *testing.T) {
	a := `{"type":"string","x-mcp-header":"A"}`
	bad := map[string]string{
		"empty":            `{"properties":{"a":{"type":"string","x-mcp-header":""}}}`,
		"not a string":     `{"properties":{"a":{"type":"string","x-mcp-header":7}}}`,
		"line break":       `{"properties":{"a":{"type":"string","x-mcp-header":"A\r\nX"}}}`,
		"space":            `{"properties":{"a":{"type":"string","x-mcp-header":"A B"}}}`,
		"number":           `{"properties":{"a":{"type":"number","x-mcp-header":"A"}}}`,
		"object":           `{"properties":{"a":{"type":"object","x-mcp-header":"A"}}}`,
		"untyped":          `{"properties":{"a":{"x-mcp-header":"A"}}}`,
		"type union":       `{"properties":{"a":{"type":["string","null"],"x-mcp-header":"A"}}}`,
		"duplicate":        `{"properties":{"a":` + a + `,"b":{"type":"string","x-mcp-header":"a"}}}`,
		"root":             a,
		"items":            `{"properties":{"a":{"items":` + a + `}}}`,
		"anyOf":            `{"properties":{"a":{"anyOf":[` + a + `]}}}`,
		"then":             `{"then":{"properties":{"a":` + a + `}}}`,
		"$defs":            `{"$defs":{"d":` + a + `}}`,
		"pattern property": `{"patternProperties":{"^a":` + a + `}}`,
		"malformed":        `{`,
	}
	for name, s := range bad {
		if _, err := tools.HeaderParams(json.RawMessage(s)); !errors.Is(err, tools.ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	// A manifest with an invalid annotation never enters the registry, however well signed.
	f, _ := setup(t)
	keys, priv := regtest.Keys(t)
	f.reg.Keys = keys
	js := regtest.PackTool(t, "read-metrics", func(m map[string]any) {
		var s any
		_ = json.Unmarshal([]byte(bad["line break"]), &s)
		m["input_schema"] = s
	})
	sig, err := tools.SignManifest(priv, js)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.reg.Register(f.ctx, js, regtest.KeyID, sig); !errors.Is(err, tools.ErrInvalid) {
		t.Fatalf("invalid annotation registered: %v", err)
	}
}
