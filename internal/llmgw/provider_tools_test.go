package llmgw

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

func toolRequest(choice string) Request {
	return Request{
		Model: "m", MaxTokens: 50,
		Messages: []Message{
			{Role: RoleUser, Content: "q"},
			callTurn("c1", "c2"), result("c1", "r1"), result("c2", "r2"),
			{Role: RoleTool, Content: "legacy"},
		},
		Tools:      []ToolDef{{Name: "demo-ops__read_metrics", Description: "d", Parameters: json.RawMessage(`{"type":"object"}`)}, {Name: "bare"}},
		ToolChoice: choice,
	}
}

func TestOpenAIToolCallingRoundTrip(t *testing.T) {
	var got map[string]any
	c := oaServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		fmt.Fprint(w, `{"model":"m","choices":[{"message":{"role":"assistant","content":null,"tool_calls":[
		  {"id":"call_1","type":"function","function":{"name":"bare","arguments":"{\"a\":1}"}}]},"finish_reason":"tool_calls"}]}`)
	})
	resp, err := c.Complete(context.Background(), toolRequest("bare"))
	if err != nil || resp.FinishReason != FinishToolCalls || len(resp.ToolCalls) != 1 ||
		resp.ToolCalls[0] != (ToolCall{ID: "call_1", Name: "bare", Arguments: `{"a":1}`}) {
		t.Fatalf("resp %+v %v", resp, err)
	}
	tc, _ := got["tool_choice"].(map[string]any)
	if fn, _ := tc["function"].(map[string]any); fn["name"] != "bare" {
		t.Fatalf("named tool_choice %v", got["tool_choice"])
	}
	tools, _ := got["tools"].([]any)
	msgs, _ := got["messages"].([]any)
	if len(tools) != 2 || len(msgs) != 5 {
		t.Fatalf("tools %v messages %v", tools, msgs)
	}
	asst, res, legacy := msgs[1].(map[string]any), msgs[2].(map[string]any), msgs[4].(map[string]any)
	if calls, _ := asst["tool_calls"].([]any); len(calls) != 2 || res["role"] != "tool" || res["tool_call_id"] != "c1" || legacy["role"] != "user" {
		t.Fatalf("turns %v %v %v", asst, res, legacy)
	}
	for _, kw := range []string{ToolChoiceAuto, ToolChoiceNone, ToolChoiceRequired} {
		if oaToolChoice(kw) != kw {
			t.Fatalf("keyword %s", kw)
		}
	}
	if oaToolChoice("") != nil {
		t.Fatal("empty choice sent")
	}
}

func TestOpenAIStreamAssemblesToolCalls(t *testing.T) {
	body := sse(`{"model":"m","choices":[{"delta":{"content":"ok "}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"bare","arguments":"{\"a\""}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":1,"id":"call_2","function":{"name":"demo-ops__read_metrics","arguments":"{}"}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":":1}"}}]},"finish_reason":"tool_calls"}]}`, `[DONE]`)
	c := oaServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) })
	var deltas []string
	resp, err := c.Stream(context.Background(), toolRequest(""), func(ch Chunk) error {
		deltas = append(deltas, ch.Delta)
		return nil
	})
	if err != nil || resp.FinishReason != FinishToolCalls || len(deltas) != 1 || len(resp.ToolCalls) != 2 ||
		resp.ToolCalls[0] != (ToolCall{ID: "call_1", Name: "bare", Arguments: `{"a":1}`}) || resp.ToolCalls[1].ID != "call_2" {
		t.Fatalf("resp %+v deltas %v err %v", resp, deltas, err)
	}
}

func TestAnthropicToolUseRoundTrip(t *testing.T) {
	var got map[string]any
	a := anthServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		fmt.Fprint(w, `{"type":"message","model":"claude","stop_reason":"tool_use","usage":{"input_tokens":1,"output_tokens":2},
		  "content":[{"type":"text","text":"let me"},{"type":"tool_use","id":"toolu_1","name":"bare","input":{"a":1}},
		  {"type":"tool_use","id":"toolu_2","name":"bare"}]}`)
	})
	resp, err := a.Complete(context.Background(), toolRequest(ToolChoiceRequired))
	if err != nil || resp.Content != "let me" || resp.FinishReason != FinishToolCalls || len(resp.ToolCalls) != 2 ||
		resp.ToolCalls[0] != (ToolCall{ID: "toolu_1", Name: "bare", Arguments: `{"a":1}`}) || resp.ToolCalls[1].Arguments != "{}" {
		t.Fatalf("resp %+v %v", resp, err)
	}
	if th, _ := got["thinking"].(map[string]any); th["type"] != "disabled" {
		t.Fatalf("thinking must be off with tools: %v", got["thinking"])
	}
	if tc, _ := got["tool_choice"].(map[string]any); tc["type"] != "any" {
		t.Fatalf("required -> any: %v", got["tool_choice"])
	}
	tools, _ := got["tools"].([]any)
	if bare, _ := tools[1].(map[string]any); fmt.Sprint(bare["input_schema"]) != "map[type:object]" {
		t.Fatalf("default input schema %v", tools)
	}
	msgs, _ := got["messages"].([]any)
	if len(msgs) != 4 { // user, assistant(tool_use x2), user(tool_result x2), user(legacy text)
		t.Fatalf("messages %v", msgs)
	}
	uses, _ := msgs[1].(map[string]any)["content"].([]any)
	results, _ := msgs[2].(map[string]any)["content"].([]any)
	if len(uses) != 2 || uses[0].(map[string]any)["type"] != "tool_use" || len(results) != 2 ||
		results[1].(map[string]any)["tool_use_id"] != "c2" || msgs[2].(map[string]any)["role"] != "user" {
		t.Fatalf("tool turns %v %v", uses, results)
	}
	for in, want := range map[string]string{ToolChoiceAuto: "auto", ToolChoiceNone: "none", "bare": "tool"} {
		if anthToolChoice(in)["type"] != want {
			t.Fatalf("choice %s", in)
		}
	}
	if anthToolChoice("") != nil {
		t.Fatal("empty choice sent")
	}
	// Without tools, thinking stays adaptive.
	plain := a.body(Request{Messages: []Message{{Role: RoleUser, Content: "q"}}}, false)
	if plain.Thinking["type"] != "adaptive" || plain.Tools != nil {
		t.Fatalf("plain request %+v", plain)
	}
}

func TestAnthropicStreamAssemblesToolUse(t *testing.T) {
	body := sse(`{"type":"message_start","message":{"model":"claude","usage":{"input_tokens":3}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"bare"}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"a\":"}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"1}"}}`,
		`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_2","name":"bare"}}`,
		`{"type":"content_block_delta","index":9,"delta":{"type":"input_json_delta","partial_json":"ignored"}}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":4}}`,
		`{"type":"message_stop"}`)
	a := anthServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) })
	resp, err := a.Stream(context.Background(), toolRequest(""), func(Chunk) error { return nil })
	if err != nil || resp.Content != "hi" || resp.FinishReason != FinishToolCalls || len(resp.ToolCalls) != 2 ||
		resp.ToolCalls[0].Arguments != `{"a":1}` || resp.ToolCalls[1].Arguments != "{}" {
		t.Fatalf("resp %+v %v", resp, err)
	}
}
