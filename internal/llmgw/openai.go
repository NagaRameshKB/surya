package llmgw

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxUpstreamBody bounds what the gateway reads from a provider response.
const maxUpstreamBody = 8 << 20

// OpenAICompat speaks the OpenAI Chat Completions and Embeddings wire protocol, which vLLM,
// Ollama, llama.cpp's server, LM Studio and OpenAI all serve. BaseURL includes the version
// prefix, e.g. "http://vllm.models.svc:8000/v1".
type OpenAICompat struct {
	BaseURL string
	APIKey  string // optional; local servers usually need none
	HTTP    *http.Client

	MaxCompletionTokens bool   // send the limit as max_completion_tokens instead of max_tokens
	Effort              string // sent as reasoning_effort; "" keeps the model default
	Signatures          bool   // return tool call signatures (extra_content) to the model
}

// NewOpenAICompat returns a client with a bounded default timeout.
func NewOpenAICompat(baseURL, apiKey string) *OpenAICompat {
	return &OpenAICompat{
		BaseURL: strings.TrimRight(baseURL, "/"), APIKey: apiKey,
		HTTP: &http.Client{Timeout: 5 * time.Minute},
	}
}

type oaMessage struct {
	Role       string       `json:"role"`
	Content    string       `json:"content"`
	ToolCalls  []oaToolCall `json:"tool_calls,omitempty"`
	ToolCallID string       `json:"tool_call_id,omitempty"`
}

type oaRequest struct {
	Model               string      `json:"model"`
	Messages            []oaMessage `json:"messages"`
	MaxTokens           int         `json:"max_tokens,omitempty"`
	MaxCompletionTokens int         `json:"max_completion_tokens,omitempty"`
	ReasoningEffort     string      `json:"reasoning_effort,omitempty"`
	Tools               []oaTool    `json:"tools,omitempty"`
	ToolChoice          any         `json:"tool_choice,omitempty"`
	Stream              bool        `json:"stream,omitempty"`
	StreamOptions       *struct {
		IncludeUsage bool `json:"include_usage"`
	} `json:"stream_options,omitempty"`
}

type oaUsage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
}

type oaResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message      oaMessage `json:"message"`
		Delta        oaMessage `json:"delta"`
		FinishReason *string   `json:"finish_reason"`
	} `json:"choices"`
	Usage *oaUsage `json:"usage"`
}

func (c *OpenAICompat) body(req Request, stream bool) oaRequest {
	r := oaRequest{Model: req.Model, ReasoningEffort: c.Effort, Stream: stream, ToolChoice: oaToolChoice(req.ToolChoice)}
	if c.MaxCompletionTokens {
		r.MaxCompletionTokens = req.MaxTokens
	} else {
		r.MaxTokens = req.MaxTokens
	}
	if len(req.Tools) > 0 {
		r.Tools = oaTools(req.Tools)
	}
	if req.System != "" {
		r.Messages = append(r.Messages, oaMessage{Role: "system", Content: req.System})
	}
	for _, m := range req.Messages {
		role := m.Role
		if role == RoleTool && m.ToolCallID == "" { // the gateway has already wrapped tool output as data
			role = RoleUser
		}
		r.Messages = append(r.Messages, oaMessage{Role: role, Content: m.Content, ToolCalls: oaCalls(m.ToolCalls, c.Signatures), ToolCallID: m.ToolCallID})
	}
	if stream {
		r.StreamOptions = &struct {
			IncludeUsage bool `json:"include_usage"`
		}{IncludeUsage: true}
	}
	return r
}

func (c *OpenAICompat) post(ctx context.Context, path string, v any) (*http.Response, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		hr.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := noRedirect(c.HTTP).Do(hr)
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

// Complete performs a non-streaming chat completion.
func (c *OpenAICompat) Complete(ctx context.Context, req Request) (Response, error) {
	resp, err := c.post(ctx, "/chat/completions", c.body(req, false))
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out oaResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxUpstreamBody)).Decode(&out); err != nil {
		return Response{}, &ProviderError{Status: resp.StatusCode, Retryable: true, Msg: "malformed response"}
	}
	if len(out.Choices) == 0 {
		return Response{}, &ProviderError{Status: resp.StatusCode, Retryable: true, Msg: "no choices"}
	}
	msg := out.Choices[0].Message
	r := Response{Model: out.Model, Content: msg.Content, ToolCalls: fromOACalls(msg.ToolCalls, c.Signatures), FinishReason: FinishStop}
	if fr := out.Choices[0].FinishReason; fr != nil && *fr != "" {
		r.FinishReason = *fr
	}
	if out.Usage != nil {
		r.Usage = Usage{InputTokens: out.Usage.PromptTokens, OutputTokens: out.Usage.CompletionTokens}
	}
	return r, nil
}

// Stream performs a streaming chat completion over server-sent events.
func (c *OpenAICompat) Stream(ctx context.Context, req Request, emit func(Chunk) error) (Response, error) {
	resp, err := c.post(ctx, "/chat/completions", c.body(req, true))
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var acc strings.Builder
	calls := oaCallAcc{signatures: c.Signatures}
	r := Response{FinishReason: FinishStop}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, maxUpstreamBody))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		data = strings.TrimSpace(data)
		if data == "[DONE]" {
			r.Content, r.ToolCalls = acc.String(), calls.result()
			return r, nil
		}
		var ev oaResponse
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			return r, &ProviderError{Status: resp.StatusCode, Retryable: true, Msg: "malformed event"}
		}
		if ev.Model != "" {
			r.Model = ev.Model
		}
		if ev.Usage != nil {
			r.Usage = Usage{InputTokens: ev.Usage.PromptTokens, OutputTokens: ev.Usage.CompletionTokens}
		}
		for _, ch := range ev.Choices {
			if ch.FinishReason != nil && *ch.FinishReason != "" {
				r.FinishReason = *ch.FinishReason
			}
			for _, d := range ch.Delta.ToolCalls { // tool calls are sent whole at the end
				calls.add(d)
			}
			if ch.Delta.Content == "" {
				continue
			}
			acc.WriteString(ch.Delta.Content)
			if err := emit(Chunk{Delta: ch.Delta.Content}); err != nil {
				return r, err
			}
		}
	}
	if err := sc.Err(); err != nil && ctx.Err() == nil {
		return r, &ProviderError{Retryable: true, Msg: "stream read error"}
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	return r, &ProviderError{Retryable: true, Msg: "stream ended without [DONE]"}
}

// EmbeddingModel binds an OpenAI-compatible client to an embedding model with a fixed size.
type EmbeddingModel struct {
	Client *OpenAICompat
	Model  string
	Dims   int
}

// ErrEmbeddingDims is returned when the server's vector size differs from the cache schema.
var ErrEmbeddingDims = errors.New("llmgw: embedding has unexpected dimensions")

// Embed calls /embeddings for one input.
func (e EmbeddingModel) Embed(ctx context.Context, text string) ([]float32, error) {
	resp, err := e.Client.post(ctx, "/embeddings", map[string]any{"model": e.Model, "input": text})
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxUpstreamBody)).Decode(&out); err != nil {
		return nil, fmt.Errorf("llmgw: embeddings: %w", err)
	}
	if len(out.Data) != 1 || len(out.Data[0].Embedding) != e.Dims {
		return nil, ErrEmbeddingDims
	}
	return out.Data[0].Embedding, nil
}
