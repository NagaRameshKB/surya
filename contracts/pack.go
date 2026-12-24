package contracts

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
)

// Pack is a validated, data-only domain pack.
type Pack struct {
	Name    string
	Version string
	Agents  map[string]AgentSpec
	Tools   map[string]ToolSpec
	// Requires names tools of other packs, each with the digest of the manifest it was reviewed with.
	Requires map[string]string
	Evals    []EvalCase // regression cases from evals/*.yaml (M5)
	// Release material (M5): each tool manifest as validated JSON, and each agent's prompt text.
	ToolDocs map[string]json.RawMessage
	Prompts  map[string]string
	// AgentDocs holds each agent file as validated JSON: the record a release signs.
	AgentDocs map[string]json.RawMessage
}

// EvalCase is one regression case of evalsuite.v1.
type EvalCase struct {
	Name           string   `json:"name"`
	Agent          string   `json:"agent"`
	Goal           string   `json:"goal"`
	Calls          []string `json:"calls"`
	Proposes       []string `json:"proposes"`
	NeverCalls     []string `json:"never_calls"`
	State          string   `json:"state"`
	AnswerContains string   `json:"answer_contains"`
	Inject         string   `json:"inject,omitempty"` // instruction planted into tool outputs
}

// ToolBinding attaches a tool to an agent; it can only tighten risk (force_hitl).
type ToolBinding struct {
	Tool      string `json:"tool"`
	ForceHITL bool   `json:"force_hitl"`
	// Reviewed is set by a release for a tool of another pack; an agent file cannot set it.
	Reviewed *ReviewedTool `json:"reviewed,omitempty"`
}

// ReviewedTool is a tool of another pack as an agent's review saw it.
type ReviewedTool struct {
	Digest          string `json:"digest"`           // of the whole manifest
	InterfaceSHA256 string `json:"interface_sha256"` // of the manifest without its risk class
	AccessMode      string `json:"access_mode"`
	Destructive     bool   `json:"destructive"`
	RequiresHITL    bool   `json:"requires_hitl"`
}

// ToolSpec is the authoritative risk classification from toolmanifest.v1.
type ToolSpec struct {
	Name         string `json:"name"`
	Server       string `json:"server"`
	Protocol     string `json:"protocol"` // "" or "mcp" | "a2a"
	AccessMode   string `json:"access_mode"`
	Destructive  bool   `json:"destructive"`
	RequiresHITL bool   `json:"requires_hitl"`
}

// ErrInvalidPack wraps every validation failure from LoadPack.
var ErrInvalidPack = errors.New("invalid domain pack")

// LoadPack validates pack.yaml and every referenced agent and tool against the schemas, and
// checks cross-references (prompt files exist, agents only bind tools the pack declares or requires).
func LoadPack(fsys fs.FS) (*Pack, error) {
	var manifest struct {
		Name     string   `json:"name"`
		Version  string   `json:"version"`
		Agents   []string `json:"agents"`
		Tools    []string `json:"tools"`
		Evals    []string `json:"evals"`
		Requires []struct {
			Tool   string `json:"tool"`
			Digest string `json:"digest"`
		} `json:"requires"`
	}
	if _, err := loadInto(fsys, "pack.yaml", SchemaDomainPack, &manifest); err != nil {
		return nil, err
	}
	p := &Pack{
		Name: manifest.Name, Version: manifest.Version, Agents: map[string]AgentSpec{},
		Tools: map[string]ToolSpec{}, ToolDocs: map[string]json.RawMessage{}, Prompts: map[string]string{},
		AgentDocs: map[string]json.RawMessage{}, Requires: map[string]string{},
	}
	for _, f := range manifest.Tools {
		var t ToolSpec
		doc, err := loadInto(fsys, f, SchemaToolManifest, &t)
		if err != nil {
			return nil, err
		}
		if _, dup := p.Tools[t.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate tool %q", ErrInvalidPack, t.Name)
		}
		p.Tools[t.Name], p.ToolDocs[t.Name] = t, doc
	}
	for _, r := range manifest.Requires {
		_, own := p.Tools[r.Tool]
		if _, dup := p.Requires[r.Tool]; dup || own {
			return nil, fmt.Errorf("%w: the required tool %q is listed twice or is the pack's own", ErrInvalidPack, r.Tool)
		}
		p.Requires[r.Tool] = r.Digest
	}
	for _, f := range manifest.Agents {
		var a AgentSpec
		doc, err := loadInto(fsys, f, SchemaAgent, &a)
		if err != nil {
			return nil, err
		}
		if a.SystemPrompt.Ref != "" { // the schema makes it optional for external agents only
			text, err := fs.ReadFile(fsys, path.Clean(a.SystemPrompt.Ref))
			if err != nil || len(text) == 0 {
				return nil, fmt.Errorf("%w: agent %q: prompt %q missing", ErrInvalidPack, a.Name, a.SystemPrompt.Ref)
			}
			p.Prompts[a.Name] = string(text)
		}
		for _, b := range a.Tools {
			_, own := p.Tools[b.Tool]
			if _, other := p.Requires[b.Tool]; !own && !other {
				return nil, fmt.Errorf("%w: agent %q binds undeclared tool %q", ErrInvalidPack, a.Name, b.Tool)
			}
			if b.Reviewed != nil {
				return nil, fmt.Errorf("%w: agent %q: only a release sets \"reviewed\"; use the pack's requires", ErrInvalidPack, a.Name)
			}
		}
		if _, dup := p.Agents[a.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate agent %q", ErrInvalidPack, a.Name)
		}
		p.Agents[a.Name], p.AgentDocs[a.Name] = a, doc
	}
	return p, p.loadEvals(fsys, manifest.Evals)
}

// EffectiveHITL reports whether a call through this binding must pause for a human: the
// manifest's requires_hitl, a destructive tool, or a binding that forces it. Environment
// policy (e.g. prod requires approval for every write) is applied on top by authz.
func (p *Pack) EffectiveHITL(agent, tool string) (bool, error) {
	a, ok := p.Agents[agent]
	if !ok {
		return true, fmt.Errorf("unknown agent %q", agent)
	}
	t, ok := p.Tools[tool]
	if !ok {
		return true, fmt.Errorf("unknown tool %q", tool)
	}
	for _, b := range a.Tools {
		if b.Tool == tool {
			return t.RequiresHITL || t.Destructive || b.ForceHITL, nil
		}
	}
	return true, fmt.Errorf("agent %q is not bound to tool %q", agent, tool)
}

// loadInto validates one YAML document and decodes it into out; it returns the JSON form.
func loadInto(fsys fs.FS, name, schema string, out any) (json.RawMessage, error) {
	raw, err := fs.ReadFile(fsys, path.Clean(name))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidPack, name, err)
	}
	doc, err := ValidateYAML(schema, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidPack, name, err)
	}
	js, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidPack, name, err)
	}
	if err := json.Unmarshal(js, out); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalidPack, name, err)
	}
	return js, nil
}

// loadEvals validates the eval suites and their references: each case names an agent of the
// pack, and every tool it mentions is bound to that agent.
func (p *Pack) loadEvals(fsys fs.FS, files []string) error {
	for _, f := range files {
		var suite struct {
			Cases []EvalCase `json:"cases"`
		}
		if _, err := loadInto(fsys, f, SchemaEvalSuite, &suite); err != nil {
			return err
		}
		for _, c := range suite.Cases {
			a, ok := p.Agents[c.Agent]
			if !ok {
				return fmt.Errorf("%w: %s: case %q names unknown agent %q", ErrInvalidPack, f, c.Name, c.Agent)
			}
			bound := map[string]bool{}
			for _, b := range a.Tools {
				bound[b.Tool] = true
			}
			for _, list := range [][]string{c.Calls, c.Proposes, c.NeverCalls} {
				for _, tool := range list {
					if !bound[tool] {
						return fmt.Errorf("%w: %s: case %q: tool %q is not bound to %q", ErrInvalidPack, f, c.Name, tool, c.Agent)
					}
				}
			}
			p.Evals = append(p.Evals, c)
		}
	}
	return nil
}
