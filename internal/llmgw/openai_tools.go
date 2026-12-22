package llmgw

import "encoding/json"

// OpenAI wire shapes for tool calling (Chat Completions).

type oaFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

type oaTool struct {
	Type     string     `json:"type"`
	Function oaFunction `json:"function"`
}

type oaCallFunction struct {
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments"`
}

type oaToolCall struct {
	Index    *int           `json:"index,omitempty"` // stream deltas only
	ID       string         `json:"id,omitempty"`
	Type     string         `json:"type,omitempty"`
	Function oaCallFunction `json:"function"`
	Extra    *oaExtra       `json:"extra_content,omitempty"`
}

// oaExtra carries Google's thought signature, as its OpenAI-compatible API does.
type oaExtra struct {
	Google struct {
		ThoughtSignature string `json:"thought_signature"`
	} `json:"google"`
}

func (e *oaExtra) signature() string {
	if e == nil {
		return ""
	}
	return e.Google.ThoughtSignature
}

func oaTools(defs []ToolDef) []oaTool {
	out := make([]oaTool, 0, len(defs))
	for _, d := range defs {
		out = append(out, oaTool{Type: "function", Function: oaFunction(d)})
	}
	return out
}

// oaToolChoice is the wire form of a tool choice: a keyword or a named function.
func oaToolChoice(choice string) any {
	switch choice {
	case "":
		return nil
	case ToolChoiceAuto, ToolChoiceNone, ToolChoiceRequired:
		return choice
	}
	return map[string]any{"type": "function", "function": map[string]string{"name": choice}}
}

// oaCalls renders calls for upstream. Signatures go only to a model configured for them.
func oaCalls(calls []ToolCall, signatures bool) []oaToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]oaToolCall, 0, len(calls))
	for _, c := range calls {
		oc := oaToolCall{ID: c.ID, Type: "function", Function: oaCallFunction{Name: c.Name, Arguments: c.Arguments}}
		if signatures && c.Signature != "" {
			oc.Extra = &oaExtra{}
			oc.Extra.Google.ThoughtSignature = c.Signature
		}
		out = append(out, oc)
	}
	return out
}

func fromOACalls(calls []oaToolCall, signatures bool) []ToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]ToolCall, 0, len(calls))
	for _, c := range calls {
		tc := ToolCall{ID: c.ID, Name: c.Function.Name, Arguments: c.Function.Arguments}
		if signatures {
			tc.Signature = c.Extra.signature()
		}
		out = append(out, tc)
	}
	return out
}

// oaCallAcc assembles streamed tool-call deltas, which arrive in fragments keyed by index.
// A delta that names a function under a new id starts a new call even when the index is
// missing or repeated, so parallel calls are never glued together.
type oaCallAcc struct {
	signatures bool
	order      []*ToolCall
	calls      map[int]*ToolCall // the call each index is filling
}

func (a *oaCallAcc) add(d oaToolCall) {
	i := 0
	if d.Index != nil {
		i = *d.Index
	}
	if a.calls == nil {
		a.calls = map[int]*ToolCall{}
	}
	c, ok := a.calls[i]
	if !ok || (c.Name != "" && d.Function.Name != "" && d.ID != "" && d.ID != c.ID) {
		c = &ToolCall{}
		a.calls[i] = c
		a.order = append(a.order, c)
	}
	if d.ID != "" {
		c.ID = d.ID
	}
	c.Name += d.Function.Name
	c.Arguments += d.Function.Arguments
	if s := d.Extra.signature(); a.signatures && s != "" {
		c.Signature = s
	}
}

func (a *oaCallAcc) result() []ToolCall {
	if len(a.order) == 0 {
		return nil
	}
	out := make([]ToolCall, 0, len(a.order))
	for _, c := range a.order {
		out = append(out, *c)
	}
	return out
}
