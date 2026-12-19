package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const demoTools = `"tools":[{"type":"function","function":{"name":"demo-ops__read_metrics"}},{"type":"function","function":{"name":"demo-ops__restart_service"}}]`

func TestMockModelCallsToolsNatively(t *testing.T) {
	h := llmHandler(quiet)
	msg := func(body string) map[string]any {
		return post(t, h, "/v1/chat/completions", body)["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	}
	m := msg(`{"model":"demo",` + demoTools + `,"messages":[{"role":"user","content":"show payments metrics"}]}`)
	call := m["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if m["content"] != nil || call["name"] != "demo-ops__read_metrics" || call["arguments"] != `{"service":"payments"}` {
		t.Fatalf("read call %v", m)
	}
	m = msg(`{"model":"demo",` + demoTools + `,"messages":[{"role":"user","content":"checkout is slow, restart it"}]}`)
	if f := m["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any); f["name"] != "demo-ops__restart_service" {
		t.Fatalf("restart call %v", m)
	}
	m = msg(`{"model":"demo","tools":[{"type":"function","function":{"name":"other"}}],"messages":[{"role":"user","content":"x"}]}`)
	if f := m["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any); f["name"] != "other" || f["arguments"] != "{}" {
		t.Fatalf("fallback call %v", m)
	}
	// After a tool result it answers in text from the result.
	m = msg(`{"model":"demo",` + demoTools + `,"messages":[{"role":"user","content":"q"},
	  {"role":"assistant","content":null,"tool_calls":[{"id":"call_demo_1","type":"function","function":{"name":"demo-ops__read_metrics","arguments":"{}"}}]},
	  {"role":"tool","tool_call_id":"call_demo_1","content":"latency_ms=120"}]}`)
	if m["content"] != "Metrics: latency_ms=120." || m["tool_calls"] != nil {
		t.Fatalf("answer %v", m)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"demo","stream":true,`+demoTools+`,"messages":[{"role":"user","content":"metrics"}]}`)))
	if b := rec.Body.String(); !strings.Contains(b, `"index":0`) || !strings.Contains(b, `"finish_reason":"tool_calls"`) || !strings.HasSuffix(b, "data: [DONE]\n\n") {
		t.Fatalf("stream %s", b)
	}
}
