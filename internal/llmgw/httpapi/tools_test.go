package httpapi

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/llmgw"
)

const toolBody = `{"model":"auto","tool_choice":{"type":"function","function":{"name":"lookup"}},
  "tools":[{"type":"function","function":{"name":"lookup","description":"d","parameters":{"type":"object"},"strict":true}}],
  "messages":[{"role":"user","content":"q"},
    {"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"lookup","arguments":"{}"}}]},
    {"role":"tool","tool_call_id":"c1","content":"r"}]}`

func TestToolCallingRequestAndResponse(t *testing.T) {
	inv := &fakeInv{res: llmgw.Result{Response: llmgw.Response{
		FinishReason: llmgw.FinishToolCalls, ToolCalls: []llmgw.ToolCall{{ID: "c2", Name: "lookup", Arguments: `{"q":1}`}},
	}}}
	h := New(inv, allow, quiet())
	w := do(h, "POST", "/v1/chat/completions", "application/json", toolBody)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	c := inv.got
	if c.ToolChoice != "lookup" || len(c.Tools) != 1 || c.Tools[0].Description != "d" || string(c.Tools[0].Parameters) != `{"type":"object"}` {
		t.Fatalf("tools %+v choice %q", c.Tools, c.ToolChoice)
	}
	if m := c.Messages[1]; m.Content != "" || len(m.ToolCalls) != 1 || m.ToolCalls[0].ID != "c1" || c.Messages[2].ToolCallID != "c1" {
		t.Fatalf("turns %+v", c.Messages)
	}
	var out struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   *string `json:"content"`
				ToolCalls []struct {
					ID       string
					Type     string
					Function struct{ Name, Arguments string }
				} `json:"tool_calls"`
			}
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	m := out.Choices[0].Message
	if m.Content != nil || len(m.ToolCalls) != 1 || m.ToolCalls[0].Type != "function" || m.ToolCalls[0].Function.Arguments != `{"q":1}` ||
		out.Choices[0].FinishReason != "tool_calls" {
		t.Fatalf("response %s", w.Body)
	}
	for _, kw := range []string{`"auto"`, `"none"`, `"required"`, `null`} {
		body := strings.Replace(toolBody, `{"type":"function","function":{"name":"lookup"}}`, kw, 1)
		if w := do(h, "POST", "/v1/chat/completions", "application/json", body); w.Code != 200 {
			t.Errorf("tool_choice %s: %d", kw, w.Code)
		}
	}
}

func TestMalformedToolFieldsRefused(t *testing.T) {
	h := New(&fakeInv{}, allow, quiet())
	for name, body := range map[string]string{
		"tool type":         strings.Replace(toolBody, `"tools":[{"type":"function"`, `"tools":[{"type":"code"`, 1),
		"empty choice":      strings.Replace(toolBody, `{"type":"function","function":{"name":"lookup"}}`, `""`, 1),
		"choice type":       strings.Replace(toolBody, `{"type":"function","function":{"name":"lookup"}}`, `{"type":"x","function":{"name":"lookup"}}`, 1),
		"choice keyword":    strings.Replace(toolBody, `{"type":"function","function":{"name":"lookup"}}`, `{"type":"function","function":{"name":"none"}}`, 1),
		"choice number":     strings.Replace(toolBody, `{"type":"function","function":{"name":"lookup"}}`, `7`, 1),
		"call type":         strings.Replace(toolBody, `"id":"c1","type":"function"`, `"id":"c1","type":"x"`, 1),
		"unknown tool attr": strings.Replace(toolBody, `"strict":true`, `"strict":true,"x":1`, 1),
	} {
		if w := do(h, "POST", "/v1/chat/completions", "application/json", body); w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

func TestStreamedToolCallsComeWholeBeforeFinish(t *testing.T) {
	inv := &fakeInv{deltas: []string{"ok"}, res: llmgw.Result{Response: llmgw.Response{
		FinishReason: llmgw.FinishToolCalls, ToolCalls: []llmgw.ToolCall{{ID: "c1", Name: "a", Arguments: "{}"}, {ID: "c2", Name: "b", Arguments: "{}"}},
	}}}
	h := New(inv, allow, quiet())
	ev := events(do(h, "POST", "/v1/chat/completions", "application/json", `{"messages":[{"role":"user","content":"hi"}],"stream":true}`).Body.String())
	if len(ev) != 5 || !strings.Contains(ev[2], `"index":1`) || !strings.Contains(ev[2], `"id":"c2"`) ||
		!strings.Contains(ev[3], `"finish_reason":"tool_calls"`) || ev[4] != "[DONE]" {
		t.Fatalf("events %q", ev)
	}
}

func TestHaltErrorsCarryScope(t *testing.T) {
	for err, scope := range map[error]string{
		errors.Join(llmgw.ErrHalted, killswitch.ErrRunHalted):  `"scope":"run"`,
		errors.Join(llmgw.ErrHalted, killswitch.ErrGlobalHalt): `"scope":"platform"`,
		llmgw.ErrHalted: `"scope":"platform"`,
	} {
		h := New(&fakeInv{err: err}, allow, quiet())
		w := do(h, "POST", "/v1/chat/completions", "application/json", okBody)
		if w.Code != 503 || !strings.Contains(w.Body.String(), `"type":"halted"`) || !strings.Contains(w.Body.String(), scope) {
			t.Errorf("%v: %d %s", err, w.Code, w.Body)
		}
		mid := &fakeInv{deltas: []string{"x"}, midErr: err}
		ev := events(do(New(mid, allow, quiet()), "POST", "/v1/chat/completions", "application/json",
			`{"messages":[{"role":"user","content":"hi"}],"stream":true}`).Body.String())
		if last := ev[len(ev)-1]; !strings.Contains(last, `"type":"halted"`) || !strings.Contains(last, scope) {
			t.Errorf("mid-stream %v: %q", err, last)
		}
	}
	w := do(New(&fakeInv{err: llmgw.ErrUnavailable}, allow, quiet()), "POST", "/v1/chat/completions", "application/json", okBody)
	if strings.Contains(w.Body.String(), "scope") {
		t.Fatalf("scope on a non-halt error: %s", w.Body)
	}
}

func TestToolCallSignaturePassesThrough(t *testing.T) {
	inv := &fakeInv{res: llmgw.Result{Response: llmgw.Response{
		FinishReason: llmgw.FinishToolCalls, ToolCalls: []llmgw.ToolCall{{ID: "c2", Name: "a", Arguments: "{}", Signature: "b3V0"}, {ID: "c3", Name: "b", Arguments: "{}"}},
	}}}
	h := New(inv, allow, quiet())
	body := strings.Replace(toolBody, `"id":"c1","type":"function"`, `"id":"c1","type":"function","extra_content":{"google":{"thought_signature":"aW4="}}`, 1)
	for _, b := range []string{body, strings.Replace(body, `"model":"auto"`, `"model":"auto","stream":true`, 1)} {
		w := do(h, "POST", "/v1/chat/completions", "application/json", b)
		if w.Code != 200 || inv.got.Messages[1].ToolCalls[0].Signature != "aW4=" {
			t.Fatalf("signature not accepted: %d %s", w.Code, w.Body)
		}
		if out := w.Body.String(); strings.Count(out, `"extra_content":{"google":{"thought_signature":"b3V0"}}`) != 1 || strings.Count(out, "extra_content") != 1 {
			t.Fatalf("signature not returned once: %s", out)
		}
	}
	bad := strings.Replace(body, `"google":{`, `"google":{"x":1,`, 1)
	if w := do(h, "POST", "/v1/chat/completions", "application/json", bad); w.Code != 400 {
		t.Fatalf("unknown extra_content field: %d", w.Code)
	}
}

func TestForcedToolChoiceErrorSaysWhatToChange(t *testing.T) {
	w := do(New(&fakeInv{err: llmgw.ErrForcedTool}, allow, quiet()), "POST", "/v1/chat/completions", "application/json", toolBody)
	if w.Code != 422 || !strings.Contains(w.Body.String(), "use tool_choice auto") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
