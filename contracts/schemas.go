// Package contracts embeds the canonical JSON Schemas and validates Git-authored documents
// (agents, tool manifests, domain packs, environments) against them. The Protobuf contracts
// live in contracts/proto and are generated into gen/go.
package contracts

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

//go:embed jsonschema/*.json
var schemaFS embed.FS

// Schema names, one per file in contracts/jsonschema.
const (
	SchemaAgent         = "agent.v1.json"
	SchemaToolManifest  = "toolmanifest.v1.json"
	SchemaDomainPack    = "domainpack.v1.json"
	SchemaEnvironment   = "environment.v1.json"
	SchemaGatewayConfig = "gatewayconfig.v1.json"
	SchemaAgentGWConfig = "agentgwconfig.v1.json"
	SchemaEvalSuite     = "evalsuite.v1.json"
)

var (
	compileOnce sync.Once
	compiled    map[string]*jsonschema.Schema
	compileErr  error
)

func compileAll() {
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	compiled = map[string]*jsonschema.Schema{}
	names := []string{SchemaAgent, SchemaToolManifest, SchemaDomainPack, SchemaEnvironment, SchemaGatewayConfig, SchemaAgentGWConfig, SchemaEvalSuite}
	for _, n := range names {
		raw, err := schemaFS.ReadFile("jsonschema/" + n)
		if err != nil {
			compileErr = err
			return
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			compileErr = fmt.Errorf("schema %s: %w", n, err)
			return
		}
		if err := c.AddResource(n, doc); err != nil {
			compileErr = fmt.Errorf("schema %s: %w", n, err)
			return
		}
	}
	for _, n := range names {
		s, err := c.Compile(n)
		if err != nil {
			compileErr = fmt.Errorf("compile %s: %w", n, err)
			return
		}
		compiled[n] = s
	}
}

// Validate checks a decoded JSON-compatible document against the named schema.
func Validate(schema string, doc any) error {
	compileOnce.Do(compileAll)
	if compileErr != nil {
		return compileErr
	}
	s, ok := compiled[schema]
	if !ok {
		return fmt.Errorf("unknown schema %q", schema)
	}
	return s.Validate(doc)
}

// DecodeYAML turns YAML into the JSON data model the validator expects (via a JSON round
// trip so numbers, maps and arrays have JSON types). Multiple documents are rejected.
func DecodeYAML(raw []byte) (any, error) {
	var v any
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("yaml: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("yaml: multiple documents are not allowed")
	}
	js, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("yaml to json: %w", err)
	}
	return jsonschema.UnmarshalJSON(bytes.NewReader(js))
}

// ValidateYAML decodes YAML and validates it against the named schema.
func ValidateYAML(schema string, raw []byte) (any, error) {
	doc, err := DecodeYAML(raw)
	if err != nil {
		return nil, err
	}
	if err := Validate(schema, doc); err != nil {
		return nil, err
	}
	return doc, nil
}
