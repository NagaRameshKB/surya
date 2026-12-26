package httpapi

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/telemetry"
)

type chat struct {
	inv  Invoker
	log  *slog.Logger
	runs RunChecker
}

type chatMessage struct {
	Role      string          `json:"role"`
	Content   json.RawMessage `json:"content"`
	Name      string          `json:"name,omitempty"`
	ToolID    string          `json:"tool_call_id,omitempty"`
	ToolCalls []wireToolCall  `json:"tool_calls,omitempty"`
}

type chatRequest struct {
	Model               string        `json:"model"`
	Messages            []chatMessage `json:"messages"`
	MaxTokens           int           `json:"max_tokens"`
	MaxCompletionTokens int           `json:"max_completion_tokens"`
	Stream              bool          `json:"stream"`
	StreamOptions       *struct {
		IncludeUsage bool `json:"include_usage"`
	} `json:"stream_options"`
	User       string          `json:"user"`
	Tools      []wireTool      `json:"tools"`
	ToolChoice json.RawMessage `json:"tool_choice"`
}

var errDecode = errors.New("decode")

// content accepts a string, null (an assistant turn that only calls tools) or an array of
// {"type":"text","text":...} parts.
func content(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err != nil {
		return "", errDecode
	}
	var b strings.Builder
	for _, p := range parts {
		if p.Type != "text" {
			return "", errDecode
		}
		b.WriteString(p.Text)
	}
	return b.String(), nil
}

func decode(r *http.Request, w http.ResponseWriter) (chatRequest, llmgw.Call, error) {
	var req chatRequest
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return req, llmgw.Call{}, errUnsupportedMedia
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return req, llmgw.Call{}, errTooLarge
		}
		return req, llmgw.Call{}, errDecode
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return req, llmgw.Call{}, errDecode // trailing data
	}
	c := llmgw.Call{
		Agent: r.Header.Get("X-Surya-Agent"), Model: req.Model, MaxTokens: req.MaxTokens,
		Tainted:     strings.EqualFold(r.Header.Get("X-Surya-Input-Trust"), "tainted"),
		Quarantined: strings.EqualFold(r.Header.Get("X-Surya-Quarantine"), "true"),
	}
	if req.MaxCompletionTokens != 0 {
		c.MaxTokens = req.MaxCompletionTokens
	}
	if c.Tools, err = toolDefs(req.Tools); err != nil {
		return req, llmgw.Call{}, err
	}
	if c.ToolChoice, err = toolChoice(req.ToolChoice); err != nil {
		return req, llmgw.Call{}, err
	}
	for _, m := range req.Messages {
		text, err := content(m.Content)
		if err != nil {
			return req, llmgw.Call{}, errDecode
		}
		calls, err := toolCalls(m.ToolCalls)
		if err != nil {
			return req, llmgw.Call{}, err
		}
		c.Messages = append(c.Messages, llmgw.Message{Role: m.Role, Content: text, ToolCalls: calls, ToolCallID: m.ToolID})
	}
	return req, c, nil
}

var (
	errTooLarge         = errors.New("too large")
	errUnsupportedMedia = errors.New("unsupported media type")
)

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "chatcmpl-" + hex.EncodeToString(b)
}

func (h *chat) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	req, call, err := decode(r, w)
	switch {
	case errors.Is(err, errTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request body too large")
		return
	case errors.Is(err, errUnsupportedMedia):
		writeError(w, http.StatusUnsupportedMediaType, "invalid_request_error", "content type must be application/json")
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "invalid_request_error", "malformed request body")
		return
	}
	if id := r.Header.Get(RunHeader); id != "" {
		ctx, err := h.clientRun(r.Context(), id)
		if err != nil {
			h.fail(w, err)
			return
		}
		r = r.WithContext(ctx)
	}
	if req.Stream {
		h.stream(w, r, req, call)
		return
	}
	res, err := h.inv.Invoke(r.Context(), call, nil)
	if err != nil {
		h.endHalted(r.Context(), err)
		h.fail(w, err)
		return
	}
	if err := h.answered(r.Context(), res.Content); err != nil {
		h.fail(w, err)
		return
	}
	setResultHeaders(w, res)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": newID(), "object": "chat.completion", "created": time.Now().Unix(), "model": res.Served,
		"choices": []any{map[string]any{
			"index": 0, "finish_reason": res.FinishReason,
			"message": assistantMessage(res),
		}},
		"usage": usage(res),
	})
}

func (h *chat) fail(w http.ResponseWriter, err error) {
	status, body := errorFor(err)
	if status >= 500 {
		h.log.Error("chat failed", "status", status, "err", telemetry.Redact(err.Error()))
	}
	writeBody(w, status, body)
}

func usage(res llmgw.Result) map[string]int64 {
	return map[string]int64{
		"prompt_tokens": res.Usage.InputTokens, "completion_tokens": res.Usage.OutputTokens,
		"total_tokens": res.Usage.InputTokens + res.Usage.OutputTokens,
	}
}

func setResultHeaders(w http.ResponseWriter, res llmgw.Result) {
	state := "miss"
	if res.Semantic {
		state = "semantic-hit"
	} else if res.CacheHit {
		state = "hit"
	}
	w.Header().Set("X-Surya-Cache", state)
	w.Header().Set("X-Surya-Served-Model", res.Served)
}

func sseEvent(w io.Writer, v any) {
	var b bytes.Buffer
	_ = json.NewEncoder(&b).Encode(v)
	_, _ = fmt.Fprintf(w, "data: %s\n", bytes.TrimRight(b.Bytes(), "\n"))
}
