package llmgw

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
)

// Limits on caller-supplied tool definitions and tool turns (docs/design/client-adapters.md,
// G4). The request body limit (1 MiB) bounds the total.
const (
	MaxTools           = 64
	MaxToolDescription = 4096
	MaxToolParameters  = 16 << 10
	MaxToolCalls       = 64
	MaxToolArguments   = 64 << 10
	MaxToolSignature   = 32 << 10
)

var (
	toolNameRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	toolCallIDRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	signatureRE  = regexp.MustCompile(`^[A-Za-z0-9+/_=-]*$`) // Base64, either alphabet
)

// validateTools checks the offered tools and the tool choice, and returns the definitions
// with their parameter schemas compacted, so equal requests have equal digests.
func validateTools(defs []ToolDef, choice string) ([]ToolDef, error) {
	if len(defs) > MaxTools {
		return nil, fmt.Errorf("%w: at most %d tools", ErrBadRequest, MaxTools)
	}
	out := make([]ToolDef, 0, len(defs))
	names := make(map[string]bool, len(defs))
	for _, d := range defs {
		if !toolNameRE.MatchString(d.Name) || names[d.Name] {
			return nil, fmt.Errorf("%w: tool names must be unique and match %s", ErrBadRequest, toolNameRE)
		}
		names[d.Name] = true
		if len(d.Description) > MaxToolDescription {
			return nil, fmt.Errorf("%w: tool description too long", ErrBadRequest)
		}
		if len(d.Parameters) > 0 {
			params, err := jsonObject(d.Parameters, MaxToolParameters)
			if err != nil {
				return nil, fmt.Errorf("%w: tool parameters must be a JSON object", ErrBadRequest)
			}
			d.Parameters = params
		}
		out = append(out, d)
	}
	switch choice {
	case "", ToolChoiceAuto, ToolChoiceNone, ToolChoiceRequired:
		if choice != "" && len(defs) == 0 {
			return nil, fmt.Errorf("%w: tool_choice needs tools", ErrBadRequest)
		}
	default:
		if !names[choice] {
			return nil, fmt.Errorf("%w: tool_choice names no offered tool", ErrBadRequest)
		}
	}
	if len(out) == 0 {
		out = nil
	}
	return out, nil
}

// forcesTool reports whether a tool choice makes the model call a tool.
func forcesTool(choice string) bool {
	return choice != "" && choice != ToolChoiceAuto && choice != ToolChoiceNone
}

// jsonObject returns raw compacted if it is one JSON object of at most limit bytes.
func jsonObject(raw []byte, limit int) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > limit || len(raw) == 0 || raw[0] != '{' || !json.Valid(raw) {
		return nil, ErrBadRequest
	}
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return nil, ErrBadRequest
	}
	return b.Bytes(), nil
}

// toolTurns tracks the calls of the latest assistant turn that still need a tool result.
type toolTurns struct {
	open map[string]bool
}

// assistant validates an assistant turn's calls and opens them.
func (t *toolTurns) assistant(m Message) (Message, error) {
	if len(t.open) > 0 {
		return m, fmt.Errorf("%w: every tool call needs a tool result before the next turn", ErrBadRequest)
	}
	if len(m.ToolCalls) > MaxToolCalls || m.ToolCallID != "" {
		return m, ErrBadRequest
	}
	t.open = make(map[string]bool, len(m.ToolCalls))
	calls := make([]ToolCall, 0, len(m.ToolCalls))
	for _, c := range m.ToolCalls {
		if !toolCallIDRE.MatchString(c.ID) || !toolNameRE.MatchString(c.Name) || t.open[c.ID] {
			return m, fmt.Errorf("%w: malformed tool call", ErrBadRequest)
		}
		args, err := jsonObject([]byte(c.Arguments), MaxToolArguments)
		if err != nil {
			return m, fmt.Errorf("%w: tool call arguments must be a JSON object", ErrBadRequest)
		}
		if len(c.Signature) > MaxToolSignature || !signatureRE.MatchString(c.Signature) {
			return m, fmt.Errorf("%w: malformed tool call signature", ErrBadRequest)
		}
		t.open[c.ID] = true
		calls = append(calls, ToolCall{ID: c.ID, Name: c.Name, Arguments: string(args), Signature: c.Signature})
	}
	if len(calls) > 0 {
		m.ToolCalls = calls
	}
	return m, nil
}

// result closes one open call. A result for no open call is refused.
func (t *toolTurns) result(id string) error {
	if !t.open[id] {
		return fmt.Errorf("%w: tool result for no open tool call", ErrBadRequest)
	}
	delete(t.open, id)
	return nil
}

// other is any turn that is neither an assistant turn nor a linked tool result.
func (t *toolTurns) other() error {
	if len(t.open) > 0 {
		return fmt.Errorf("%w: every tool call needs a tool result before the next turn", ErrBadRequest)
	}
	return nil
}
