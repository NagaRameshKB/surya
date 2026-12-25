// Package httpapi exposes the gateway as an OpenAI-compatible HTTP API
// (POST /v1/chat/completions) behind OIDC authentication. Every response carries hardening
// headers; errors are generic and never echo request content or internals. (M2)
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/killswitch"
	"github.com/NagaRameshKB/surya/internal/llmgw"
)

// MaxBody is the request body limit.
const MaxBody = 1 << 20

// Invoker is satisfied by *llmgw.Gateway.
type Invoker interface {
	Invoke(ctx context.Context, c llmgw.Call, emit func(llmgw.Chunk) error) (llmgw.Result, error)
}

// RunChecker is satisfied by *runs.Store: nil only for a working client run of the caller.
type RunChecker interface {
	Check(ctx context.Context, runID string) error
	// Halted ends a client run whose call the kill switch refused (D1: a halt is final).
	Halted(ctx context.Context, runID, scope string) error
	// Answered notes a model's answer when the run in ctx is one case of an evaluation.
	Answered(ctx context.Context, text string) error
}

// Option configures New.
type Option func(*chat)

// WithRuns admits client run ids (header X-Surya-Run-Id) confirmed by c (OSS-03 G1).
// Without it every request naming a run is refused.
func WithRuns(c RunChecker) Option { return func(h *chat) { h.runs = c } }

// New returns the API handler. authn must reject unauthenticated requests (authn.Middleware).
func New(inv Invoker, authn func(http.Handler) http.Handler, log *slog.Logger, opts ...Option) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	c := &chat{inv: inv, log: log}
	for _, o := range opts {
		o(c)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("POST /v1/chat/completions", authn(c))
	return httpx.Harden(httpx.LogRequests(mux, log))
}

type apiError struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	// Scope is set when a call cannot be retried as it is: "run" (this run is over) or "platform" (G5).
	Scope string `json:"scope,omitempty"`
}

// errorFor is the error body for err, without its text.
func errorFor(err error) (int, errorBody) {
	status, typ, msg := statusFor(err)
	b := errorBody{Message: msg, Type: typ}
	if errors.Is(err, llmgw.ErrHalted) {
		b.Scope = killswitch.Scope(err)
	} else if errors.Is(err, llmgw.ErrRunEnded) {
		b.Scope = "run"
	}
	return status, b
}

func writeError(w http.ResponseWriter, status int, typ, msg string) {
	writeBody(w, status, errorBody{Message: msg, Type: typ})
}

func writeBody(w http.ResponseWriter, status int, b errorBody) {
	e := apiError{Error: b}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(e)
}

// statusFor maps gateway errors to HTTP without exposing their text.
func statusFor(err error) (int, string, string) {
	switch {
	case errors.Is(err, llmgw.ErrBadRequest):
		return http.StatusBadRequest, "invalid_request_error", "invalid request"
	case errors.Is(err, llmgw.ErrRunEnded):
		return http.StatusForbidden, "run_ended", "the run reached a limit of its agent's record and has ended"
	case errors.Is(err, llmgw.ErrForbidden):
		return http.StatusForbidden, "permission_error", "not permitted"
	case errors.Is(err, llmgw.ErrBudgetExhausted):
		return http.StatusPaymentRequired, "budget_exhausted", "the budget of this environment, agent or run is exhausted"
	case errors.Is(err, llmgw.ErrForcedTool):
		return http.StatusUnprocessableEntity, "no_eligible_model", "no eligible model accepts a forced tool choice; use tool_choice auto"
	case errors.Is(err, llmgw.ErrNoCandidate):
		return http.StatusUnprocessableEntity, "no_eligible_model", "no model is eligible for this request"
	case errors.Is(err, llmgw.ErrThrottled):
		return http.StatusTooManyRequests, "throttled", "throttled by the platform governor"
	case errors.Is(err, llmgw.ErrHalted):
		return http.StatusServiceUnavailable, "halted", "halted by kill switch"
	case errors.Is(err, llmgw.ErrUnavailable):
		return http.StatusServiceUnavailable, "unavailable", "governance service unavailable"
	case errors.Is(err, llmgw.ErrAllFailed), errors.Is(err, llmgw.ErrStreamBroken):
		return http.StatusBadGateway, "upstream_error", "model providers unavailable"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "timeout", "request cancelled"
	}
	var pe *llmgw.ProviderError
	if errors.As(err, &pe) {
		return http.StatusBadGateway, "upstream_error", "model provider rejected the request"
	}
	return http.StatusInternalServerError, "internal_error", "internal error"
}
