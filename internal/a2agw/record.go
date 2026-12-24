package a2agw

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
)

var (
	errNotRegistered = errors.New("a2agw: the agent is not registered in this environment")
	errNotReviewed   = errors.New("a2agw: the agent's security review is missing or has expired")
)

// tools returns the tools the run may use and those that always need a person: the reviewed
// record's where the environment requires registration, else the configured ones.
func (s *Server) tools(ctx context.Context) (allowed, force []string, err error) {
	if s.Records == nil {
		return s.AllowedTools, s.ForceHITLTools, nil
	}
	a, err := s.Records.BuiltIn(ctx, s.Agent)
	switch {
	case err != nil:
		return nil, nil, err
	case a.Enforced() && a.Unreviewed:
		return nil, nil, errNotReviewed
	case a.Enforced():
		return a.Tools, slices.Sorted(maps.Keys(a.ForceHITL)), nil
	case a.Registration == "required" || a.Tampered:
		return nil, nil, errNotRegistered
	}
	return s.AllowedTools, s.ForceHITLTools, nil
}

// toolsOrRefuse is tools; when the run may not start it answers the request and returns false.
func (s *Server) toolsOrRefuse(ctx context.Context, w http.ResponseWriter) (allowed, force []string, ok bool) {
	allowed, force, err := s.tools(ctx)
	switch {
	case err == nil:
		return allowed, force, true
	case errors.Is(err, errNotRegistered), errors.Is(err, errNotReviewed):
		s.log().Warn("a2a run refused", "agent", s.Agent, "err", err.Error())
		writeErr(w, http.StatusForbidden, "PERMISSION_DENIED", "PERMISSION_DENIED", "not permitted")
	default:
		s.log().Error("a2a agent record lookup failed", "agent", s.Agent, "err", err.Error())
		writeErr(w, http.StatusServiceUnavailable, "UNAVAILABLE", "UNAVAILABLE", "unavailable")
	}
	return nil, nil, false
}
