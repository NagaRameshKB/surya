package llmgw

import (
	"encoding/json"
	"strings"
)

// Anthropic Messages wire shapes for tool use.

// anthBlock is one content block: text, tool_use (assistant) or tool_result (user).
type anthBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   string          `json:"content,omitempty"`
}

type anthTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema"`
}

var emptySchema = json.RawMessage(`{"type":"object"}`)

func anthTools(defs []ToolDef) []anthTool {
	out := make([]anthTool, 0, len(defs))
	for _, d := range defs {
		schema := d.Parameters
		if len(schema) == 0 {
			schema = emptySchema
		}
		out = append(out, anthTool{Name: d.Name, Description: d.Description, InputSchema: schema})
	}
	return out
}

func anthToolChoice(choice string) map[string]string {
	switch choice {
	case "":
		return nil
	case ToolChoiceAuto, ToolChoiceNone:
		return map[string]string{"type": choice}
	case ToolChoiceRequired:
		return map[string]string{"type": "any"}
	}
	return map[string]string{"type": "tool", "name": choice}
}

// usesTools reports whether a request offers tools or carries tool turns. Thinking is then
// off unless the model refuses that (ThinkingAlways): the OpenAI-compatible API has no place
// to carry thinking blocks. They are never sent back, for any turn: they hold only while the
// system prompt is unchanged, and the gateway extends it once a tool result taints the input.
func usesTools(req Request) bool {
	if len(req.Tools) > 0 {
		return true
	}
	for _, m := range req.Messages {
		if len(m.ToolCalls) > 0 || m.ToolCallID != "" {
			return true
		}
	}
	return false
}

// anthMessages converts the turns. Consecutive linked tool results become one user turn of
// tool_result blocks, right after the assistant turn whose calls they answer.
func anthMessages(msgs []Message) []anthMessage {
	var out []anthMessage
	for _, m := range msgs {
		switch {
		case m.Role == RoleAssistant:
			var blocks []anthBlock
			if m.Content != "" {
				blocks = append(blocks, anthBlock{Type: "text", Text: m.Content})
			}
			for _, c := range m.ToolCalls {
				blocks = append(blocks, anthBlock{Type: "tool_use", ID: c.ID, Name: c.Name, Input: json.RawMessage(c.Arguments)})
			}
			out = append(out, anthMessage{Role: RoleAssistant, Content: blocks})
		case m.Role == RoleTool && m.ToolCallID != "":
			b := anthBlock{Type: "tool_result", ToolUseID: m.ToolCallID, Content: m.Content}
			if n := len(out); n > 0 && out[n-1].Role == RoleUser && out[n-1].Content[0].Type == "tool_result" {
				out[n-1].Content = append(out[n-1].Content, b)
				continue
			}
			out = append(out, anthMessage{Role: RoleUser, Content: []anthBlock{b}})
		default:
			out = append(out, anthMessage{Role: RoleUser, Content: []anthBlock{{Type: "text", Text: m.Content}}})
		}
	}
	return out
}

// anthOutput splits response blocks into text and tool calls. Thinking blocks are dropped.
func anthOutput(blocks []anthBlock) (string, []ToolCall) {
	var b strings.Builder
	var calls []ToolCall
	for _, c := range blocks {
		switch c.Type {
		case "text":
			b.WriteString(c.Text)
		case "tool_use":
			args := string(c.Input)
			if args == "" {
				args = "{}"
			}
			calls = append(calls, ToolCall{ID: c.ID, Name: c.Name, Arguments: args})
		}
	}
	return b.String(), calls
}

// anthCallAcc assembles streamed tool_use blocks (content_block_start, then input_json_delta
// fragments), keyed by content block index.
type anthCallAcc struct {
	order []int
	calls map[int]*ToolCall
}

func (a *anthCallAcc) start(index int, b anthBlock) {
	if b.Type != "tool_use" {
		return
	}
	if a.calls == nil {
		a.calls = map[int]*ToolCall{}
	}
	a.calls[index] = &ToolCall{ID: b.ID, Name: b.Name}
	a.order = append(a.order, index)
}

func (a *anthCallAcc) delta(index int, partial string) {
	if c, ok := a.calls[index]; ok {
		c.Arguments += partial
	}
}

func (a *anthCallAcc) result() []ToolCall {
	if len(a.order) == 0 {
		return nil
	}
	out := make([]ToolCall, 0, len(a.order))
	for _, i := range a.order {
		c := *a.calls[i]
		if c.Arguments == "" {
			c.Arguments = "{}"
		}
		out = append(out, c)
	}
	return out
}
