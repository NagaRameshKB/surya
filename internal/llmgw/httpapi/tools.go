package httpapi

import (
	"bytes"
	"encoding/json"

	"github.com/NagaRameshKB/surya/internal/llmgw"
)

// OpenAI tool-calling shapes on the caller side (docs/design/client-adapters.md, G4).

type wireTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
		Strict      *bool           `json:"strict"` // accepted; providers apply their own rules
	} `json:"function"`
}

type wireToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
	Extra struct {
		Google struct {
			ThoughtSignature string `json:"thought_signature"`
		} `json:"google"`
	} `json:"extra_content"` // Google's field; clients of Gemini 3 send it back unchanged
}

func toolDefs(tools []wireTool) ([]llmgw.ToolDef, error) {
	out := make([]llmgw.ToolDef, 0, len(tools))
	for _, t := range tools {
		if t.Type != "function" {
			return nil, errDecode
		}
		out = append(out, llmgw.ToolDef{Name: t.Function.Name, Description: t.Function.Description, Parameters: t.Function.Parameters})
	}
	return out, nil
}

// toolChoice accepts "auto", "none", "required" or {"type":"function","function":{"name":...}}.
func toolChoice(raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return "", errDecode
		}
		return s, nil
	}
	var named struct {
		Type     string `json:"type"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	if err := json.Unmarshal(raw, &named); err != nil || named.Type != "function" || named.Function.Name == "" {
		return "", errDecode
	}
	switch named.Function.Name { // a function named like a keyword would change meaning
	case llmgw.ToolChoiceAuto, llmgw.ToolChoiceNone, llmgw.ToolChoiceRequired:
		return "", errDecode
	}
	return named.Function.Name, nil
}

func toolCalls(calls []wireToolCall) ([]llmgw.ToolCall, error) {
	if len(calls) == 0 {
		return nil, nil
	}
	out := make([]llmgw.ToolCall, 0, len(calls))
	for _, c := range calls {
		if c.Type != "" && c.Type != "function" {
			return nil, errDecode
		}
		out = append(out, llmgw.ToolCall{
			ID: c.ID, Name: c.Function.Name, Arguments: c.Function.Arguments, Signature: c.Extra.Google.ThoughtSignature,
		})
	}
	return out, nil
}

// wireCalls renders tool calls for a response; index is set for stream deltas.
func wireCalls(calls []llmgw.ToolCall, stream bool) []map[string]any {
	out := make([]map[string]any, 0, len(calls))
	for i, c := range calls {
		m := map[string]any{
			"id": c.ID, "type": "function",
			"function": map[string]any{"name": c.Name, "arguments": c.Arguments},
		}
		if c.Signature != "" {
			m["extra_content"] = map[string]any{"google": map[string]any{"thought_signature": c.Signature}}
		}
		if stream {
			m["index"] = i
		}
		out = append(out, m)
	}
	return out
}

// assistantMessage is the response message: content is null when the model only called tools.
func assistantMessage(res llmgw.Result) map[string]any {
	m := map[string]any{"role": "assistant", "content": res.Content}
	if len(res.ToolCalls) > 0 {
		m["tool_calls"] = wireCalls(res.ToolCalls, false)
		if res.Content == "" {
			m["content"] = nil
		}
	}
	return m
}
