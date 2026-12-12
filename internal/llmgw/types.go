package llmgw

import (
	"context"
	"errors"
	"fmt"
)

// Roles accepted from callers. RoleSystem is set only by the gateway itself (trusted channel).
const (
	RoleUser      = "user"
	RoleAssistant = "assistant"
	RoleTool      = "tool"
)

// Finish reasons, normalised to the OpenAI vocabulary.
const (
	FinishStop          = "stop"
	FinishLength        = "length"
	FinishContentFilter = "content_filter"
	FinishToolCalls     = "tool_calls"
)

// Message is one conversational turn. Content is untrusted unless it is Request.System.
type Message struct {
	Role    string
	Content string
}

// Request is the provider-neutral request.
type Request struct {
	Model     string // upstream model id; set by the gateway per candidate
	System    string // trusted instructions, server-owned only
	Messages  []Message
	MaxTokens int
}

// Usage is token accounting reported by the provider.
type Usage struct {
	InputTokens  int64
	OutputTokens int64
}

// Response is a complete (or fully accumulated streamed) completion.
type Response struct {
	Model        string
	Content      string
	FinishReason string
	Usage        Usage
}

// Chunk is one streamed delta.
type Chunk struct {
	Delta string
}

// Provider is one model endpoint.
type Provider interface {
	Complete(ctx context.Context, req Request) (Response, error)
	// Stream calls emit for every delta and returns the accumulated response. An emit error
	// aborts the stream and is returned unchanged.
	Stream(ctx context.Context, req Request, emit func(Chunk) error) (Response, error)
}

// Embedder turns text into a fixed-size vector for the semantic cache.
type Embedder interface {
	Embed(ctx context.Context, text string) ([]float32, error)
}

// Halter is the kill-switch hook (M4 implements it over NATS). A non-nil error stops the call.
type Halter interface {
	Halted(ctx context.Context) error
}

// ProviderError is an upstream failure. Retryable errors may fail over to the next candidate
// as long as no token has been emitted.
type ProviderError struct {
	Status    int // HTTP status, 0 for transport errors
	Retryable bool
	Msg       string
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("llm provider: status %d: %s", e.Status, e.Msg)
}

// classifyStatus maps an HTTP status to a ProviderError.
func classifyStatus(status int, msg string) *ProviderError {
	retry := status == 408 || status == 409 || status == 425 || status == 429 || status >= 500
	return &ProviderError{Status: status, Retryable: retry, Msg: msg}
}

// IsRetryable reports whether err allows failover to another candidate.
func IsRetryable(err error) bool {
	var pe *ProviderError
	if errors.As(err, &pe) {
		return pe.Retryable
	}
	return false
}

// Sentinel errors surfaced to the HTTP layer.
var (
	ErrNoCandidate     = errors.New("llmgw: no eligible model")
	ErrAllFailed       = errors.New("llmgw: all candidates failed")
	ErrStreamBroken    = errors.New("llmgw: stream failed after first token")
	ErrBadRequest      = errors.New("llmgw: invalid request")
	ErrForbidden       = errors.New("llmgw: forbidden")
	ErrUnavailable     = errors.New("llmgw: governance dependency unavailable")
	ErrBudgetExhausted = errors.New("llmgw: budget exhausted")
	ErrHalted          = errors.New("llmgw: halted")
	ErrThrottled       = errors.New("llmgw: throttled by the supervisory governor")
)
