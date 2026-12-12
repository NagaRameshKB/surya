package llmgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func anthServer(t *testing.T, h http.HandlerFunc) *Anthropic {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return NewAnthropic(srv.URL, "key-test", "high", srv.Client())
}

func TestAnthropicCompleteRequestShape(t *testing.T) {
	var body map[string]any
	a := anthServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("X-Api-Key") != "key-test" || r.Header.Get("Anthropic-Version") != AnthropicVersion {
			t.Errorf("path %s headers %v", r.URL.Path, r.Header)
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"m","type":"message","role":"assistant","model":"claude-opus-5-5",
		  "content":[{"type":"thinking","thinking":"","signature":"s"},{"type":"text","text":"ok"}],
		  "stop_reason":"refusal","usage":{"input_tokens":11,"output_tokens":4}}`)
	})
	resp, err := a.Complete(context.Background(), Request{
		Model: "claude-opus-5-5", System: "sys", MaxTokens: 64,
		Messages: []Message{{Role: RoleUser, Content: "q"}, {Role: RoleAssistant, Content: "a"}, {Role: RoleUser, Content: "q2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Content != "ok" || resp.FinishReason != FinishContentFilter || resp.Usage != (Usage{11, 4}) {
		t.Fatalf("resp %+v", resp)
	}
	th, _ := body["thinking"].(map[string]any)
	oc, _ := body["output_config"].(map[string]any)
	if th["type"] != "adaptive" || oc["effort"] != "high" {
		t.Fatalf("thinking/effort: %v %v", body["thinking"], body["output_config"])
	}
	for _, banned := range []string{"temperature", "top_p", "top_k"} {
		if _, ok := body[banned]; ok {
			t.Fatalf("sampling parameter %s sent", banned)
		}
	}
	if msgs := body["messages"].([]any); len(msgs) != 3 || msgs[1].(map[string]any)["role"] != "assistant" {
		t.Fatalf("messages %v", body["messages"])
	}
}

func TestAnthropicErrors(t *testing.T) {
	for status, retry := range map[int]bool{400: false, 429: true, 529: true} {
		a := anthServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprint(w, `{"type":"error","error":{"type":"x","message":"y"}}`)
		})
		_, err := a.Complete(context.Background(), Request{Model: "m", MaxTokens: 1})
		var pe *ProviderError
		if !errors.As(err, &pe) || pe.Status != status || pe.Retryable != retry {
			t.Errorf("status %d: %v", status, err)
		}
	}
	dead := NewAnthropic("http://127.0.0.1:1", "k", "", nil)
	if _, err := dead.Complete(context.Background(), Request{Model: "m", MaxTokens: 1}); !IsRetryable(err) {
		t.Errorf("transport: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dead.Complete(ctx, Request{Model: "m", MaxTokens: 1}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}
}

func anthSSE(w http.ResponseWriter, events ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	for _, e := range events {
		var probe struct{ Type string }
		_ = json.Unmarshal([]byte(e), &probe)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", probe.Type, e)
	}
}

func TestAnthropicStream(t *testing.T) {
	a := anthServer(t, func(w http.ResponseWriter, _ *http.Request) {
		anthSSE(w,
			`{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[],"usage":{"input_tokens":5,"output_tokens":0}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"zzz"}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Hel"}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"lo"}}`,
			`{"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"input_tokens":6,"output_tokens":9}}`,
			`{"type":"message_stop"}`)
	})
	var n int
	resp, err := a.Stream(context.Background(), Request{Model: "m", MaxTokens: 9}, func(Chunk) error { n++; return nil })
	if err != nil || resp.Content != "Hello" || n != 2 || resp.FinishReason != FinishLength ||
		resp.Usage != (Usage{6, 9}) || resp.Model != "claude-haiku-5-5" {
		t.Fatalf("resp %+v n=%d err=%v", resp, n, err)
	}
	stop := errors.New("stop")
	if _, err := a.Stream(context.Background(), Request{Model: "m", MaxTokens: 9}, func(Chunk) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("emit error: %v", err)
	}
	bad := anthServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	if _, err := bad.Stream(context.Background(), Request{Model: "m", MaxTokens: 1}, func(Chunk) error { return nil }); !IsRetryable(err) {
		t.Fatalf("503 stream: %v", err)
	}
}

func TestAnthropicFinishMapping(t *testing.T) {
	for in, want := range map[string]string{"end_turn": FinishStop, "tool_use": FinishToolCalls, "stop_sequence": FinishStop} {
		if got := anthropicFinish(in); got != want {
			t.Errorf("%s -> %s", in, got)
		}
	}
}

func TestAnthropicStreamFailures(t *testing.T) {
	for name, body := range map[string]string{
		"overloaded": "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\"}}\n\n",
		"truncated":  "data: {\"type\":\"message_start\",\"message\":{\"model\":\"m\"}}\n\n",
		"malformed":  "data: {oops\n\n",
	} {
		a := anthServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) })
		if _, err := a.Stream(context.Background(), Request{Model: "m", MaxTokens: 1}, func(Chunk) error { return nil }); !IsRetryable(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	a := anthServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "{bad") })
	if _, err := a.Complete(context.Background(), Request{Model: "m", MaxTokens: 1}); !IsRetryable(err) {
		t.Errorf("malformed complete: %v", err)
	}
	if NewAnthropic("https://x", "k", "", nil).HTTP == nil {
		t.Error("default client")
	}
}
