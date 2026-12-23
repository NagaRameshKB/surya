package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

type fakeInv struct {
	got    llmgw.Call
	run    string // tenancy.RunFrom of the last call
	res    llmgw.Result
	err    error
	deltas []string
	midErr error
}

func (f *fakeInv) Invoke(ctx context.Context, c llmgw.Call, emit func(llmgw.Chunk) error) (llmgw.Result, error) {
	f.got, f.run = c, tenancy.RunFrom(ctx)
	if f.err != nil {
		return llmgw.Result{}, f.err
	}
	if emit != nil {
		for _, d := range f.deltas {
			if err := emit(llmgw.Chunk{Delta: d}); err != nil {
				return llmgw.Result{}, err
			}
		}
		if f.midErr != nil {
			return llmgw.Result{}, f.midErr
		}
	}
	return f.res, nil
}

func allow(next http.Handler) http.Handler { return next }

func deny(http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
	})
}

func do(h http.Handler, method, path, ctype, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

const okBody = `{"model":"auto","messages":[{"role":"user","content":"hi"}],"max_tokens":16}`

func TestChatCompletion(t *testing.T) {
	inv := &fakeInv{res: llmgw.Result{Response: llmgw.Response{
		Content: "hello", FinishReason: "stop",
		Usage: llmgw.Usage{InputTokens: 3, OutputTokens: 1},
	}, Served: "local", CacheHit: true}}
	h := New(inv, allow, quiet())
	w := do(h, "POST", "/v1/chat/completions", "application/json; charset=utf-8", okBody,
		"X-Surya-Input-Trust", "tainted", "X-Surya-Quarantine", "true")
	if w.Code != 200 || w.Header().Get("X-Surya-Cache") != "hit" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("%d %v %s", w.Code, w.Header(), w.Body)
	}
	var out struct {
		Object  string
		Choices []struct{ Message struct{ Content string } }
		Usage   struct {
			TotalTokens int64 `json:"total_tokens"`
		}
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Object != "chat.completion" || out.Choices[0].Message.Content != "hello" || out.Usage.TotalTokens != 4 {
		t.Fatalf("body %s", w.Body)
	}
	if !inv.got.Tainted || !inv.got.Quarantined || inv.got.MaxTokens != 16 || inv.got.Messages[0].Content != "hi" {
		t.Fatalf("call %+v", inv.got)
	}
	parts := `{"messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]}],"max_completion_tokens":5}`
	if w := do(h, "POST", "/v1/chat/completions", "application/json", parts); w.Code != 200 || inv.got.Messages[0].Content != "ab" || inv.got.MaxTokens != 5 {
		t.Fatalf("parts: %d %+v", w.Code, inv.got)
	}
	inv.res.Semantic = true
	if w := do(h, "POST", "/v1/chat/completions", "application/json", okBody); w.Header().Get("X-Surya-Cache") != "semantic-hit" {
		t.Fatal("semantic header")
	}
}

func TestRejectsMalformedRequests(t *testing.T) {
	inv := &fakeInv{}
	h := New(inv, allow, quiet())
	cases := map[string]struct {
		ctype, body string
		want        int
	}{
		"unknown field":  {"application/json", `{"messages":[],"temperature":2}`, 400},
		"trailing data":  {"application/json", okBody + `{}`, 400},
		"not json":       {"application/json", `{"messages":`, 400},
		"image part":     {"application/json", `{"messages":[{"role":"user","content":[{"type":"image_url","text":""}]}]}`, 400},
		"number content": {"application/json", `{"messages":[{"role":"user","content":5}]}`, 400},
		"form post":      {"application/x-www-form-urlencoded", "a=b", 415},
		"no type":        {"", okBody, 415},
		"too large":      {"application/json", `{"model":"` + strings.Repeat("a", MaxBody) + `"}`, 413},
	}
	for name, c := range cases {
		if w := do(h, "POST", "/v1/chat/completions", c.ctype, c.body); w.Code != c.want {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

func TestErrorMapping(t *testing.T) {
	cases := map[error]int{
		llmgw.ErrBadRequest: 400, llmgw.ErrForbidden: 403, llmgw.ErrRunEnded: 403, llmgw.ErrBudgetExhausted: 402,
		llmgw.ErrNoCandidate: 422, llmgw.ErrHalted: 503, llmgw.ErrUnavailable: 503,
		llmgw.ErrAllFailed: 502, llmgw.ErrStreamBroken: 502, context.Canceled: 504,
		&llmgw.ProviderError{Status: 400}: 502, errors.New("pq: secret internal detail 10.1.2.3"): 500,
	}
	for e, want := range cases {
		h := New(&fakeInv{err: e}, allow, quiet())
		w := do(h, "POST", "/v1/chat/completions", "application/json", okBody)
		if w.Code != want || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "10.1.2.3") {
			t.Errorf("%v: %d %s", e, w.Code, w.Body)
		}
	}
}

func TestRoutingAuthAndHeaders(t *testing.T) {
	h := New(&fakeInv{}, deny, nil)
	if w := do(h, "POST", "/v1/chat/completions", "application/json", okBody); w.Code != 401 {
		t.Fatalf("authn bypass: %d", w.Code)
	}
	if w := do(h, "GET", "/healthz", "", ""); w.Code != 200 || w.Body.String() != "ok\n" {
		t.Fatalf("healthz %d", w.Code)
	}
	if w := do(h, "GET", "/v1/chat/completions", "", ""); w.Code != 405 {
		t.Fatalf("method: %d", w.Code)
	}
	if w := do(h, "GET", "/admin/../../etc/passwd", "", ""); w.Code != 307 || w.Header().Get("Location") != "/etc/passwd" {
		t.Fatalf("path cleaning: %d", w.Code) // redirected to a clean path, which then 404s
	}
	w := do(h, "GET", "/etc/passwd", "", "")
	if w.Code != 404 {
		t.Fatalf("unknown path: %d", w.Code)
	}
	for _, hd := range []string{"Content-Security-Policy", "X-Frame-Options", "Cache-Control", "Strict-Transport-Security"} {
		if w.Header().Get(hd) == "" {
			t.Errorf("missing %s on %d", hd, w.Code)
		}
	}
}

func events(body string) []string {
	var out []string
	for _, l := range strings.Split(body, "\n") {
		if d, ok := strings.CutPrefix(l, "data: "); ok {
			out = append(out, d)
		}
	}
	return out
}

func TestStreaming(t *testing.T) {
	inv := &fakeInv{deltas: []string{"he", "llo"}, res: llmgw.Result{Response: llmgw.Response{
		FinishReason: "stop",
		Usage:        llmgw.Usage{InputTokens: 2, OutputTokens: 2},
	}}}
	h := New(inv, allow, quiet())
	body := `{"messages":[{"role":"user","content":"hi"}],"stream":true,"stream_options":{"include_usage":true}}`
	w := do(h, "POST", "/v1/chat/completions", "application/json", body)
	ev := events(w.Body.String())
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/event-stream" || len(ev) != 6 || ev[5] != "[DONE]" {
		t.Fatalf("%d %q", w.Code, ev)
	}
	if !strings.Contains(ev[1], `"content":"he"`) || !strings.Contains(ev[3], `"finish_reason":"stop"`) || !strings.Contains(ev[4], `"total_tokens":4`) {
		t.Fatalf("events %q", ev)
	}
	inv.midErr = llmgw.ErrStreamBroken
	ev = events(do(h, "POST", "/v1/chat/completions", "application/json", body).Body.String())
	if last := ev[len(ev)-1]; !strings.Contains(last, "upstream_error") || strings.Contains(strings.Join(ev, ""), "[DONE]") {
		t.Fatalf("broken stream must end with an error and no [DONE]: %q", ev)
	}
	inv.err = llmgw.ErrBudgetExhausted // fails before the first token: normal JSON error
	if w := do(h, "POST", "/v1/chat/completions", "application/json", body); w.Code != 402 {
		t.Fatalf("pre-stream error: %d", w.Code)
	}
	inv.err, inv.midErr, inv.deltas = nil, nil, nil
	ev = events(do(h, "POST", "/v1/chat/completions", "application/json", `{"messages":[{"role":"user","content":"hi"}],"stream":true}`).Body.String())
	if len(ev) != 3 || ev[2] != "[DONE]" {
		t.Fatalf("empty completion stream: %q", ev)
	}
	var b bytes.Buffer
	sseEvent(&b, map[string]any{"a": "<b>"})
	if !strings.Contains(b.String(), `\u003cb\u003e`) { // HTML-escaped: inert if ever rendered
		t.Fatalf("sse encoding %q", b.String())
	}
}

// A client can tell a run that reached its limit from a plain refusal, and must not retry it.
func TestRunEndedSaysSo(t *testing.T) {
	w := do(New(&fakeInv{err: errors.Join(llmgw.ErrRunEnded, errors.New("detail"))}, allow, quiet()), "POST", "/v1/chat/completions", "application/json", okBody)
	if b := w.Body.String(); w.Code != 403 || !strings.Contains(b, `"type":"run_ended"`) || !strings.Contains(b, `"scope":"run"`) || strings.Contains(b, "detail") {
		t.Fatalf("%d %s", w.Code, b)
	}
}
