package tools

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/NagaRameshKB/surya/internal/audit"
)

// headerKey is the MCP 2026-07-28 schema extension that asks clients to mirror an argument
// into the Mcp-Param-{name} request header.
const headerKey = "x-mcp-header"

// HeaderParam is one argument a tool wants mirrored into a header.
type HeaderParam struct {
	Name string   // the {name} in Mcp-Param-{name}
	Path []string // the property names that lead to the argument
	Type string   // string, integer or boolean
}

var (
	headerTokenRE = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$") // RFC 9110 token
	headerTypes   = []string{"string", "integer", "boolean"}
	// Keywords whose value is a schema or a list of schemas, and those that map names to
	// schemas. An annotation below any of them is not statically reachable, so it is invalid.
	subSchemas = []string{
		"items", "prefixItems", "contains", "additionalProperties", "unevaluatedProperties",
		"unevaluatedItems", "propertyNames", "oneOf", "anyOf", "allOf", "not", "if", "then", "else",
	}
	subSchemaMaps = []string{"patternProperties", "dependentSchemas", "$defs", "definitions"}
)

// HeaderParams returns the header annotations of an input schema, or ErrInvalid when one
// breaks the rules of the MCP specification (Streamable HTTP, "Schema Extension").
func HeaderParams(schema json.RawMessage) ([]HeaderParam, error) {
	var root any
	if err := json.Unmarshal(schema, &root); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var out []HeaderParam
	seen := map[string]bool{}
	err := walkSchema(root, nil, true, func(s map[string]any, path []string, reachable bool) error {
		raw, ok := s[headerKey]
		if !ok {
			return nil
		}
		name, _ := raw.(string)
		typ, _ := s["type"].(string)
		switch {
		case !reachable || len(path) == 0:
			return fmt.Errorf("%w: %s is allowed only on plain (nested) properties", ErrInvalid, headerKey)
		case !headerTokenRE.MatchString(name):
			return fmt.Errorf("%w: %s must be an HTTP header token", ErrInvalid, headerKey)
		case !slices.Contains(headerTypes, typ):
			return fmt.Errorf("%w: %s %q needs type string, integer or boolean", ErrInvalid, headerKey, name)
		case seen[strings.ToLower(name)]:
			return fmt.Errorf("%w: %s %q is used twice", ErrInvalid, headerKey, name)
		}
		seen[strings.ToLower(name)] = true
		out = append(out, HeaderParam{Name: name, Path: slices.Clone(path), Type: typ})
		return nil
	})
	return out, err
}

// WithoutHeaderParams returns the schema without its header annotations. The gateway shows
// this form to its own clients: it reads arguments from the body and mirrors them itself.
func WithoutHeaderParams(schema json.RawMessage) json.RawMessage {
	var root any
	if json.Unmarshal(schema, &root) != nil {
		return schema
	}
	found := false
	_ = walkSchema(root, nil, true, func(s map[string]any, _ []string, _ bool) error {
		if _, ok := s[headerKey]; ok {
			found = true
			delete(s, headerKey)
		}
		return nil
	})
	if !found {
		return schema
	}
	canon, err := audit.Canonical(root)
	if err != nil {
		return schema
	}
	return json.RawMessage(canon)
}

// walkSchema visits every schema in node, in a stable order. reachable is true while the path
// from the root uses only "properties" keys.
func walkSchema(node any, path []string, reachable bool, visit func(map[string]any, []string, bool) error) error {
	s, ok := node.(map[string]any)
	if !ok {
		return nil // true, false or malformed
	}
	if err := visit(s, path, reachable); err != nil {
		return err
	}
	if props, ok := s["properties"].(map[string]any); ok {
		for _, k := range slices.Sorted(maps.Keys(props)) {
			if err := walkSchema(props[k], append(slices.Clone(path), k), reachable, visit); err != nil {
				return err
			}
		}
	}
	var below []any
	for _, k := range subSchemas {
		if list, ok := s[k].([]any); ok {
			below = append(below, list...)
		} else if sub, ok := s[k]; ok {
			below = append(below, sub)
		}
	}
	for _, k := range subSchemaMaps {
		m, _ := s[k].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(m)) {
			below = append(below, m[name])
		}
	}
	for _, sub := range below {
		if err := walkSchema(sub, path, false, visit); err != nil {
			return err
		}
	}
	return nil
}
