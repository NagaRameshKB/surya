package llmgw

import (
	"context"
	"encoding/json"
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
// ToolCalls are an assistant turn's calls; ToolCallID links a tool turn to one of them. Both
// are omitted from JSON when empty, so digests of plain chat calls are unchanged.
type Message struct {
	Role       string
	Content    string
	ToolCalls  []ToolCall `json:",omitempty"`
	ToolCallID string     `json:",omitempty"`
}

// ToolDef is a function the caller offers the model. The gateway executes nothing: the caller
// runs the call (through surya-agentgw for governed tools) and sends the result back.
type ToolDef struct {
	Name        string
	Description string          `json:",omitempty"`
	Parameters  json.RawMessage `json:",omitempty"` // a JSON Schema object
}

// ToolCall is a model's request to call a function. Arguments is model output (untrusted).
type ToolCall struct {
	ID        string
	Name      string
	Arguments string // a JSON object as text, as the OpenAI wire format carries it
	// Signature is an opaque provider token some models (Gemini 3) want back with the call.
	// It is untrusted: size-limited, sent only to models configured for it, never logged.
	Signature string `json:",omitempty"`
}

// Tool choices besides a function name.
const (
	ToolChoiceAuto     = "auto"
	ToolChoiceNone     = "none"
	ToolChoiceRequired = "required"
)

// Request is the provider-neutral request.
type Request struct {
	Model      string // upstream model id; set by the gateway per candidate
	System     string // trusted instructions, server-owned only
	Messages   []Message
	MaxTokens  int
	Tools      []ToolDef
	ToolChoice string // "" (auto), auto, none, required or a tool name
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
	ToolCalls    []ToolCall `json:",omitempty"`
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
	ErrNoCandidate  = errors.New("llmgw: no eligible model")
	ErrForcedTool   = errors.New("llmgw: no eligible model accepts a forced tool choice")
	ErrAllFailed    = errors.New("llmgw: all candidates failed")
	ErrStreamBroken = errors.New("llmgw: stream failed after first token")
	ErrBadRequest   = errors.New("llmgw: invalid request")
	ErrForbidden    = errors.New("llmgw: forbidden")
	ErrUnavailable  = errors.New("llmgw: governance dependency unavailable")
	// ErrRunEnded is ErrForbidden for a run that reached a limit of its agent's record.
	ErrRunEnded        = fmt.Errorf("%w: the run reached a limit of its agent's record", ErrForbidden)
	ErrBudgetExhausted = errors.New("llmgw: budget exhausted")
	ErrHalted          = errors.New("llmgw: halted")
	ErrThrottled       = errors.New("llmgw: throttled by the supervisory governor")
)
