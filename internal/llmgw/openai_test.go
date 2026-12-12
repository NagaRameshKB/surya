package llmgw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func oaServer(t *testing.T, h http.HandlerFunc) *OpenAICompat {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return NewOpenAICompat(srv.URL+"/v1/", "k-test")
}

func TestOpenAICompleteMapsRequestAndResponse(t *testing.T) {
	var got oaRequest
	c := oaServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k-test" {
			t.Errorf("path %s auth %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		fmt.Fprint(w, `{"model":"m1","choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"length"}],"usage":{"prompt_tokens":7,"completion_tokens":2}}`)
	})
	resp, err := c.Complete(context.Background(), Request{
		Model: "m1", System: "sys", MaxTokens: 9,
		Messages: []Message{{Role: RoleUser, Content: "q"}, {Role: RoleTool, Content: "data"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Content != "hi" || resp.FinishReason != FinishLength || resp.Usage != (Usage{7, 2}) {
		t.Fatalf("resp %+v", resp)
	}
	if len(got.Messages) != 3 || got.Messages[0].Role != "system" || got.Messages[2].Role != RoleUser || got.MaxTokens != 9 {
		t.Fatalf("upstream request %+v", got)
	}
}

func TestOpenAIErrorsClassified(t *testing.T) {
	for status, retry := range map[int]bool{400: false, 401: false, 429: true, 500: true, 503: true} {
		c := oaServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
		_, err := c.Complete(context.Background(), Request{})
		var pe *ProviderError
		if !errors.As(err, &pe) || pe.Status != status || IsRetryable(err) != retry {
			t.Errorf("status %d: err %v", status, err)
		}
	}
	c := oaServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"choices":[]}`) })
	if _, err := c.Complete(context.Background(), Request{}); !IsRetryable(err) {
		t.Errorf("empty choices: %v", err)
	}
	c = oaServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `not json`) })
	if _, err := c.Complete(context.Background(), Request{}); !IsRetryable(err) {
		t.Errorf("malformed: %v", err)
	}
	dead := NewOpenAICompat("http://127.0.0.1:1/v1", "")
	if _, err := dead.Complete(context.Background(), Request{}); !IsRetryable(err) {
		t.Errorf("transport: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dead.Complete(ctx, Request{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

func sse(events ...string) string {
	var b strings.Builder
	for _, e := range events {
		b.WriteString("data: " + e + "\n\n")
	}
	return b.String()
}

func TestOpenAIStream(t *testing.T) {
	body := sse(`{"model":"m","choices":[{"delta":{"content":"he"}}]}`,
		`{"choices":[{"delta":{"content":""}}]}`,
		`{"choices":[{"delta":{"content":"llo"},"finish_reason":"stop"}]}`,
		`{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}`, `[DONE]`)
	c := oaServer(t, func(w http.ResponseWriter, r *http.Request) {
		var req oaRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !req.Stream || req.StreamOptions == nil || !req.StreamOptions.IncludeUsage {
			t.Errorf("stream flags %+v", req)
		}
		fmt.Fprint(w, ": keep-alive\n"+body)
	})
	var deltas []string
	resp, err := c.Stream(context.Background(), Request{}, func(ch Chunk) error {
		deltas = append(deltas, ch.Delta)
		return nil
	})
	if err != nil || resp.Content != "hello" || len(deltas) != 2 || resp.Usage != (Usage{3, 2}) || resp.Model != "m" {
		t.Fatalf("resp %+v deltas %v err %v", resp, deltas, err)
	}
	stop := errors.New("client gone")
	if _, err := c.Stream(context.Background(), Request{}, func(Chunk) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("emit error not propagated: %v", err)
	}
}

func TestOpenAIStreamFailures(t *testing.T) {
	for name, body := range map[string]string{
		"truncated": sse(`{"choices":[{"delta":{"content":"x"}}]}`),
		"malformed": sse(`{nope`),
	} {
		c := oaServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) })
		if _, err := c.Stream(context.Background(), Request{}, func(Chunk) error { return nil }); !IsRetryable(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := oaServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) })
	if _, err := c.Stream(context.Background(), Request{}, nil); !IsRetryable(err) {
		t.Errorf("502: %v", err)
	}
}

func TestEmbeddings(t *testing.T) {
	c := oaServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			t.Errorf("path %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"data":[{"embedding":[0.1,0.2,0.3]}]}`)
	})
	v, err := EmbeddingModel{Client: c, Model: "e", Dims: 3}.Embed(context.Background(), "x")
	if err != nil || len(v) != 3 {
		t.Fatalf("%v %v", v, err)
	}
	if _, err := (EmbeddingModel{Client: c, Model: "e", Dims: 4}).Embed(context.Background(), "x"); !errors.Is(err, ErrEmbeddingDims) {
		t.Fatalf("dims: %v", err)
	}
	bad := oaServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `[`) })
	if _, err := (EmbeddingModel{Client: bad, Dims: 3}).Embed(context.Background(), "x"); err == nil {
		t.Fatal("malformed embeddings accepted")
	}
	down := oaServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) })
	if _, err := (EmbeddingModel{Client: down, Dims: 3}).Embed(context.Background(), "x"); err == nil {
		t.Fatal("500 accepted")
	}
}
