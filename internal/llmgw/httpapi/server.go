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
	"time"

	"github.com/NagaRameshKB/surya/internal/llmgw"
	"github.com/NagaRameshKB/surya/internal/telemetry"
)

// MaxBody is the request body limit.
const MaxBody = 1 << 20

// Invoker is satisfied by *llmgw.Gateway.
type Invoker interface {
	Invoke(ctx context.Context, c llmgw.Call, emit func(llmgw.Chunk) error) (llmgw.Result, error)
}

// New returns the API handler. authn must reject unauthenticated requests (authn.Middleware).
func New(inv Invoker, authn func(http.Handler) http.Handler, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("POST /v1/chat/completions", authn(&chat{inv: inv, log: log}))
	return harden(logRequests(mux, log))
}

// harden sets security headers on every response, including errors and 404s.
func harden(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(c int) { s.status = c; s.ResponseWriter.WriteHeader(c) }

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func logRequests(next http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		log.Info("http", "method", r.Method, "path", telemetry.Redact(r.URL.Path),
			"status", sw.status, "ms", time.Since(start).Milliseconds())
	})
}

type apiError struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

func writeError(w http.ResponseWriter, status int, typ, msg string) {
	var e apiError
	e.Error.Message, e.Error.Type = msg, typ
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(e)
}

// statusFor maps gateway errors to HTTP without exposing their text.
func statusFor(err error) (int, string, string) {
	switch {
	case errors.Is(err, llmgw.ErrBadRequest):
		return http.StatusBadRequest, "invalid_request_error", "invalid request"
	case errors.Is(err, llmgw.ErrForbidden):
		return http.StatusForbidden, "permission_error", "not permitted"
	case errors.Is(err, llmgw.ErrBudgetExhausted):
		return http.StatusPaymentRequired, "budget_exhausted", "budget exhausted for this environment"
	case errors.Is(err, llmgw.ErrNoCandidate):
		return http.StatusUnprocessableEntity, "no_eligible_model", "no model is eligible for this request"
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
