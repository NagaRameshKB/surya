package llmgw

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// AnthropicVersion is the Messages API version the adapter speaks. On it, sampling
// parameters (temperature, top_p, top_k) are rejected, so the adapter never sends them.
const AnthropicVersion = "2026-10-21"

// Anthropic adapts the Anthropic Messages API over HTTPS. It is written against the wire
// protocol rather than the official SDK because the SDK's module graph pulls in an MPL-2.0
// test dependency, which the permissive license gate (invariant 9) denies.
//
// Request shape follows the current models: adaptive thinking, effort in output_config, no
// sampling parameters, no assistant prefill. A refusal stop reason surfaces as
// FinishContentFilter. Server-side model fallbacks are not enabled, because the router and
// the audit record must name the model that actually served the request.
type Anthropic struct {
	BaseURL string
	APIKey  string
	Effort  string // low | medium | high | xhigh | max; "" keeps the model default
	HTTP    *http.Client
	// ThinkingAlways is for models that refuse disabled thinking (Opus and Sonnet 5.5 and
	// 5.6): tool requests then keep adaptive thinking. Such models also refuse a forced tool
	// choice, so the router never offers them one.
	ThinkingAlways bool
}

// NewAnthropic builds an adapter for baseURL (https://api.anthropic.com or a compatible
// private endpoint).
func NewAnthropic(baseURL, apiKey, effort string, hc *http.Client) *Anthropic {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Minute}
	}
	return &Anthropic{BaseURL: strings.TrimRight(baseURL, "/"), APIKey: apiKey, Effort: effort, HTTP: hc}
}

type anthText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type anthMessage struct {
	Role    string      `json:"role"`
	Content []anthBlock `json:"content"`
}

type anthRequest struct {
	Model        string            `json:"model"`
	MaxTokens    int               `json:"max_tokens"`
	System       []anthText        `json:"system,omitempty"`
	Messages     []anthMessage     `json:"messages"`
	Tools        []anthTool        `json:"tools,omitempty"`
	ToolChoice   map[string]string `json:"tool_choice,omitempty"`
	Thinking     map[string]string `json:"thinking"`
	OutputConfig map[string]string `json:"output_config,omitempty"`
	Stream       bool              `json:"stream,omitempty"`
}

type anthUsage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

type anthResponse struct {
	Type       string      `json:"type"`
	Model      string      `json:"model"`
	Content    []anthBlock `json:"content"`
	StopReason string      `json:"stop_reason"`
	Usage      anthUsage   `json:"usage"`
}

func (a *Anthropic) body(req Request, stream bool) anthRequest {
	r := anthRequest{
		Model: req.Model, MaxTokens: req.MaxTokens, Stream: stream,
		Thinking: map[string]string{"type": "adaptive"},
	}
	if a.Effort != "" {
		r.OutputConfig = map[string]string{"effort": a.Effort}
	}
	if req.System != "" {
		r.System = []anthText{{Type: "text", Text: req.System}}
	}
	r.Messages = anthMessages(req.Messages)
	if usesTools(req) {
		if !a.ThinkingAlways {
			r.Thinking = map[string]string{"type": "disabled"}
		}
		if len(req.Tools) > 0 {
			r.Tools, r.ToolChoice = anthTools(req.Tools), anthToolChoice(req.ToolChoice)
		}
	}
	return r
}

func (a *Anthropic) post(ctx context.Context, body anthRequest) (*http.Response, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, a.BaseURL+"/v1/messages", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("x-api-key", a.APIKey)
	hr.Header.Set("anthropic-version", AnthropicVersion)
	resp, err := noRedirect(a.HTTP).Do(hr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &ProviderError{Retryable: true, Msg: "transport error"}
	}
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxUpstreamBody))
		_ = resp.Body.Close()
		return nil, classifyStatus(resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return resp, nil
}

func anthropicFinish(stop string) string {
	switch stop {
	case "max_tokens", "model_context_window_exceeded":
		return FinishLength
	case "refusal":
		return FinishContentFilter
	case "tool_use":
		return FinishToolCalls
	}
	return FinishStop
}

// Complete performs a non-streaming Messages call.
func (a *Anthropic) Complete(ctx context.Context, req Request) (Response, error) {
	resp, err := a.post(ctx, a.body(req, false))
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var msg anthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxUpstreamBody)).Decode(&msg); err != nil {
		return Response{}, &ProviderError{Status: resp.StatusCode, Retryable: true, Msg: "malformed response"}
	}
	text, calls := anthOutput(msg.Content) // thinking blocks are never forwarded
	return Response{
		Model: msg.Model, Content: text, ToolCalls: calls, FinishReason: anthropicFinish(msg.StopReason),
		Usage: Usage{InputTokens: msg.Usage.InputTokens, OutputTokens: msg.Usage.OutputTokens},
	}, nil
}

type anthEvent struct {
	Type         string       `json:"type"`
	Index        int          `json:"index"`
	Message      anthResponse `json:"message"`
	ContentBlock anthBlock    `json:"content_block"`
	Delta        struct {
		Type        string `json:"type"`
		Text        string `json:"text"`
		PartialJSON string `json:"partial_json"`
		StopReason  string `json:"stop_reason"`
	} `json:"delta"`
	Usage anthUsage `json:"usage"`
	Error struct {
		Type string `json:"type"`
	} `json:"error"`
}

// Stream performs a streaming Messages call, emitting text deltas only. Tool calls are
// assembled and returned whole in the response.
func (a *Anthropic) Stream(ctx context.Context, req Request, emit func(Chunk) error) (Response, error) {
	resp, err := a.post(ctx, a.body(req, true))
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var acc strings.Builder
	var calls anthCallAcc
	r := Response{FinishReason: FinishStop}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, maxUpstreamBody))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		var ev anthEvent
		if err := json.Unmarshal([]byte(strings.TrimSpace(data)), &ev); err != nil {
			return r, &ProviderError{Status: resp.StatusCode, Retryable: true, Msg: "malformed event"}
		}
		switch ev.Type {
		case "message_start":
			r.Model, r.Usage.InputTokens = ev.Message.Model, ev.Message.Usage.InputTokens
		case "content_block_start":
			calls.start(ev.Index, ev.ContentBlock)
		case "content_block_delta":
			if ev.Delta.Type == "input_json_delta" {
				calls.delta(ev.Index, ev.Delta.PartialJSON)
				continue
			}
			if ev.Delta.Type != "text_delta" || ev.Delta.Text == "" {
				continue
			}
			acc.WriteString(ev.Delta.Text)
			if err := emit(Chunk{Delta: ev.Delta.Text}); err != nil {
				return r, err
			}
		case "message_delta":
			r.FinishReason, r.Usage.OutputTokens = anthropicFinish(ev.Delta.StopReason), ev.Usage.OutputTokens
			if ev.Usage.InputTokens > 0 {
				r.Usage.InputTokens = ev.Usage.InputTokens
			}
		case "message_stop":
			r.Content, r.ToolCalls = acc.String(), calls.result()
			return r, nil
		case "error":
			return r, &ProviderError{Status: resp.StatusCode, Retryable: true, Msg: "stream error: " + ev.Error.Type}
		}
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	return r, &ProviderError{Retryable: true, Msg: "stream ended without message_stop"}
}
