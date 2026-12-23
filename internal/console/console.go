// Package console is the read side of the operations console (Rule 19): run lists and
// decision traces, live run events (SSE), metrics, registry views and studio validation.
// Every query runs in the caller's tenant and environment through tenancy.WithTx (RLS), after
// an OPA decision; the console never writes the registry or a run.
package console

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"time"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Errors map to 403, 404, 400 and 429; anything else is 503 without detail.
var (
	ErrForbidden = errors.New("console: not permitted")
	ErrNotFound  = errors.New("console: not found")
	ErrInvalid   = errors.New("console: invalid request")
	ErrBusy      = errors.New("console: too many live streams")
)

// Authorizer is satisfied by *authz.Authorizer.
type Authorizer interface {
	Authorize(ctx context.Context, action string, res authz.Resource) (authz.Decision, error)
}

// Service serves the console API.
type Service struct {
	DB    tenancy.Beginner
	Authz Authorizer
	// Registry verifies the agent records shown (GET /v1/registry/agents).
	Registry *agents.Registry
	// Static is the built web console (web/dist); nil serves no UI.
	Static fs.FS
	// MaxStreams bounds concurrent live streams per user in one environment (default 4).
	MaxStreams int
	// Slots counts live streams across replicas (NATSSlots). Nil counts in this process only,
	// which is right for a single process and tests; agentgw always sets it.
	Slots Slots
	// Done ends every live stream when closed (process shutdown); the UI reconnects with
	// Last-Event-ID to another replica. Nil never closes.
	Done <-chan struct{}
	// Poll is the live stream's refresh interval (default 500 ms); MaxStream ends a stream.
	Poll, MaxStream time.Duration
	// ClientID and Issuer are published to the UI as its OIDC public-client settings.
	ClientID, Issuer string
	// Scopes are requested at sign-in after "openid" (the quick start's Dex asks for groups
	// and the gateway audience). Development shows the development-mode banner (quick start).
	Scopes      []string
	Development bool
	// Releases says that this gateway serves the release API (config section "release").
	Releases bool
	Now      func() time.Time

	local localSlots
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// authorize asks OPA for action on the caller's own environment.
func (s *Service) authorize(ctx context.Context, action string) (tenancy.Principal, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return p, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	res := authz.Resource{TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind}
	if _, err := s.Authz.Authorize(ctx, action, res); err != nil {
		return p, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	return p, nil
}

// Routes registers the console API on mux behind authn, and the UI at /console/ unauthenticated
// (static files only; the UI holds its token in memory and calls the API with it).
//
//	GET  /v1/runs                     recent runs (?state=)
//	GET  /v1/runs/{id}                one run with its decision traces
//	GET  /v1/runs/{id}/events         live run events (text/event-stream)
//	GET  /v1/metrics/summary          24 h success, cost, cache hits, budget, pending approvals
//	GET  /v1/registry/tools           signed tool registry (risk is read-only here)
//	GET  /v1/registry/agents          agents with their registration records
//	GET  /v1/registry/unregistered    logins that act without a registered agent
//	POST /v1/studio/validate          validate a pack draft without storing it
func (s *Service) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	h := func(pattern string, f func(http.ResponseWriter, *http.Request) error) {
		mux.Handle(pattern, authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := f(w, r); err != nil {
				writeErr(w, err)
			}
		})))
	}
	h("GET /v1/runs", s.listRuns)
	h("GET /v1/runs/{id}", s.getRun)
	h("GET /v1/runs/{id}/events", s.stream)
	h("GET /v1/metrics/summary", s.metrics)
	h("GET /v1/registry/tools", s.tools)
	h("GET /v1/registry/agents", s.agents)
	h("GET /v1/registry/unregistered", s.unregistered)
	h("POST /v1/studio/validate", s.validate)
	if s.Static != nil {
		mux.Handle("GET /console/", s.ui())
		mux.HandleFunc("GET /console/config.json", s.uiConfig)
	}
}

func errBody(msg string) map[string]any {
	return map[string]any{"error": map[string]string{"message": msg}}
}

func writeErr(w http.ResponseWriter, err error) {
	var v *validationError
	switch {
	case errors.As(err, &v):
		httpx.WriteJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "errors": v.msgs})
	case errors.Is(err, ErrInvalid):
		httpx.WriteJSON(w, http.StatusBadRequest, errBody("invalid request"))
	case errors.Is(err, ErrForbidden):
		httpx.WriteJSON(w, http.StatusForbidden, errBody("not permitted"))
	case errors.Is(err, ErrNotFound):
		httpx.WriteJSON(w, http.StatusNotFound, errBody("not found"))
	case errors.Is(err, ErrBusy):
		httpx.WriteJSON(w, http.StatusTooManyRequests, errBody("too many live streams"))
	default:
		httpx.WriteJSON(w, http.StatusServiceUnavailable, errBody("unavailable"))
	}
}
