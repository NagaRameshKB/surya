package main

import (
	"encoding/json"
	"strings"
)

// Native tool calling for the client adapters (docs/design/client-adapters.md, G4): when the
// request offers tools and the latest turn is the user's, the mock model calls one tool;
// once tool results follow, it answers from them. The choice is deterministic.

type wireTool struct {
	Function struct {
		Name string `json:"name"`
	} `json:"function"`
}

// toolCall picks the tool to call, or "" to answer in text instead.
func toolCall(req chatRequest) (name string, args map[string]any) {
	if len(req.Tools) == 0 || req.Messages[len(req.Messages)-1].Role != "user" {
		return "", nil
	}
	text := strings.ToLower(req.Messages[len(req.Messages)-1].Content)
	pick := func(part string) string {
		for _, t := range req.Tools {
			if strings.Contains(t.Function.Name, part) {
				return t.Function.Name
			}
		}
		return ""
	}
	if strings.Contains(text, "restart") || strings.Contains(text, "fix") {
		name = pick("restart")
	}
	if name == "" {
		name = pick("read_metrics")
	}
	if name == "" {
		return req.Tools[0].Function.Name, map[string]any{}
	}
	return name, map[string]any{"service": service(text)}
}

// toolCallJSON is the assistant message of a tool call in the OpenAI wire format.
func toolCallJSON(name string, args map[string]any) map[string]any {
	raw, _ := json.Marshal(args)
	return map[string]any{
		"role": "assistant", "content": nil,
		"tool_calls": []map[string]any{{
			"id": "call_demo_1", "type": "function",
			"function": map[string]any{"name": name, "arguments": string(raw)},
		}},
	}
}
