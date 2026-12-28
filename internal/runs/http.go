package runs

import (
	"errors"
	"net/http"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/killswitch"
)

// Routes registers the client-run API on mux behind authn:
//
//	POST /v1/runs               {"agent"?, "version"?, "launch"?: "person" | "service", "ticket"?, "goal"?} -> {"run_id", "agent", "state", "started_at"}
//	POST /v1/runs/{id}/finish   {"outcome": "completed" | "failed"}
func (s *Store) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	mux.Handle("POST /v1/runs", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Agent   string `json:"agent"`
			Version string `json:"version"`
			Launch  string `json:"launch"`
			Ticket  string `json:"ticket"`
			Goal    string `json:"goal"`
		}
		if err := httpx.DecodeJSON(w, r, 6*maxGoal, &body); err != nil {
			httpx.WriteJSON(w, http.StatusBadRequest, errBody("invalid request"))
			return
		}
		run, err := s.Register(r.Context(), body.Agent, body.Version, Launch{Mode: body.Launch, Token: r.Header.Get(LaunchedByHeader), Ticket: body.Ticket, Goal: body.Goal})
		if err != nil {
			writeErr(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, run)
	})))
	mux.Handle("POST /v1/runs/{id}/finish", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Outcome string `json:"outcome"`
		}
		if err := httpx.DecodeJSON(w, r, 4096, &body); err != nil || (body.Outcome != "completed" && body.Outcome != "failed") {
			httpx.WriteJSON(w, http.StatusBadRequest, errBody("invalid request"))
			return
		}
		if err := s.Finish(r.Context(), r.PathValue("id"), body.Outcome == "failed"); err != nil {
			writeErr(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"run_id": r.PathValue("id"), "outcome": body.Outcome})
	})))
}

func errBody(msg string) map[string]any {
	return map[string]any{"error": map[string]string{"message": msg}}
}

// writeErr maps errors without echoing internals.
func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNoLaunchAudience):
		httpx.WriteJSON(w, http.StatusServiceUnavailable, errBody(errNoLaunchAudience.Error()))
	case errors.Is(err, errLaunchToken):
		httpx.WriteJSON(w, http.StatusForbidden, errBody(errLaunchToken.Error()))
	case errors.Is(err, ErrBadRequest):
		httpx.WriteJSON(w, http.StatusBadRequest, errBody("invalid request"))
	case errors.Is(err, ErrNotFound):
		httpx.WriteJSON(w, http.StatusNotFound, errBody("not found"))
	case errors.Is(err, ErrForbidden):
		httpx.WriteJSON(w, http.StatusForbidden, errBody("not permitted"))
	case errors.Is(err, ErrHalted):
		// The same type and scope as surya-gw's halt error, so that clients handle both alike (G5).
		httpx.WriteJSON(w, http.StatusServiceUnavailable, map[string]any{"error": map[string]string{
			"type": "halted", "scope": killswitch.Scope(err), "message": "halted by the kill switch",
		}})
	case errors.Is(err, ErrThrottled):
		httpx.WriteJSON(w, http.StatusTooManyRequests, errBody("throttled by the platform governor"))
	default:
		httpx.WriteJSON(w, http.StatusServiceUnavailable, errBody("unavailable"))
	}
}
