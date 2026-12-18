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

func oaCalls(calls []ToolCall) []oaToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]oaToolCall, 0, len(calls))
	for _, c := range calls {
		out = append(out, oaToolCall{ID: c.ID, Type: "function", Function: oaCallFunction{Name: c.Name, Arguments: c.Arguments}})
	}
	return out
}

func fromOACalls(calls []oaToolCall) []ToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]ToolCall, 0, len(calls))
	for _, c := range calls {
		out = append(out, ToolCall{ID: c.ID, Name: c.Function.Name, Arguments: c.Function.Arguments})
	}
	return out
}

// oaCallAcc assembles streamed tool-call deltas, which arrive in fragments keyed by index.
type oaCallAcc struct {
	order []int
	calls map[int]*ToolCall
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
	if !ok {
		c = &ToolCall{}
		a.calls[i] = c
		a.order = append(a.order, i)
	}
	if d.ID != "" {
		c.ID = d.ID
	}
	c.Name += d.Function.Name
	c.Arguments += d.Function.Arguments
}

func (a *oaCallAcc) result() []ToolCall {
	if len(a.order) == 0 {
		return nil
	}
	out := make([]ToolCall, 0, len(a.order))
	for _, i := range a.order {
		out = append(out, *a.calls[i])
	}
	return out
}
