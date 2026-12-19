// Package httpx holds the HTTP hardening shared by SURYA's API servers: security headers on
// every response (errors and 404s included), redacted request logging and bounded JSON I/O.
package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/NagaRameshKB/surya/internal/telemetry"
)

// Harden sets security headers on every response.
func Harden(next http.Handler) http.Handler {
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

// LogRequests logs method, redacted path, status and latency; never bodies or headers.
func LogRequests(next http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		log.Info("http", "method", r.Method, "path", telemetry.Redact(r.URL.Path),
			"status", sw.status, "ms", time.Since(start).Milliseconds())
	})
}

// ErrBody is returned by DecodeJSON for malformed, oversized or trailing input.
var ErrBody = errors.New("httpx: invalid request body")

// DecodeJSON reads exactly one JSON value of at most limit bytes, rejecting unknown fields.
func DecodeJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrBody
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ErrBody
	}
	return nil
}

// WriteJSON writes v with status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// DrainDelay is how long a gateway keeps serving after SIGTERM, with /readyz already failing,
// so Kubernetes removes the pod from its Service before the listener closes
// (docs/design/horizontal-scale.md, section 4).
const DrainDelay = 5 * time.Second

// Serve runs srv until ctx is done, then shuts it down gracefully. TLS is used when both
// certFile and keyFile are set.
func Serve(ctx context.Context, srv *http.Server, certFile, keyFile string, log *slog.Logger) error {
	return ServeDrained(ctx, srv, certFile, keyFile, 0, log)
}

// ServeDrained is Serve that keeps serving for drain after ctx is done, before shutting down.
func ServeDrained(ctx context.Context, srv *http.Server, certFile, keyFile string, drain time.Duration, log *slog.Logger) error {
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", srv.Addr, "tls", certFile != "")
		if certFile != "" {
			errc <- srv.ListenAndServeTLS(certFile, keyFile)
			return
		}
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	if drain > 0 {
		log.Info("draining before shutdown", "for", drain.String())
		select {
		case err := <-errc:
			return err
		case <-time.After(drain):
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Ready answers GET /readyz: 200 while ready reports true, 503 otherwise. Readiness is only
// for routing; a gateway that is not ready still refuses unsafe work on its own.
func Ready(ready func() bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if ready == nil || !ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	}
}
