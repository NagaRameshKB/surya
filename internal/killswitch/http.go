package killswitch

import (
	"errors"
	"net/http"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Routes registers the kill-switch API on mux behind authn:
//
//	POST /v1/halts/runs/{id}                   {"reason"} halt one run (run.halt)
//	GET  /v1/halts/agents                      stopped agents of the caller's environment (agent.read)
//	POST /v1/halts/agents/{name}               {"reason"} stop one agent (run.halt)
//	POST /v1/halts/agents/{name}/resume        {"reason"} a second person resumes it (agent.resume; after an automatic stop agent.resume_automatic)
//	POST /v1/halts/global                      {"reason"} halt the platform (MFA)
//	POST /v1/halts/global/lifts                {"reason"} first operator asks to lift
//	POST /v1/halts/global/lifts/{id}/confirm   second, different operator confirms
//	GET  /v1/halts/status                      this process's view (any authenticated caller)
func (c *Controller) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler, view *State) {
	reason := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		var body struct {
			Reason string `json:"reason"`
		}
		if err := httpx.DecodeJSON(w, r, 4096, &body); err != nil || body.Reason == "" || len(body.Reason) > 1024 {
			httpx.WriteJSON(w, http.StatusBadRequest, errBody("a reason (1..1024 bytes) is required"))
			return "", false
		}
		return body.Reason, true
	}
	mux.Handle("POST /v1/halts/runs/{id}", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if why, ok := reason(w, r); ok {
			rc, err := c.HaltRun(r.Context(), r.PathValue("id"), why)
			reply(w, http.StatusAccepted, rc, err)
		}
	})))
	mux.Handle("GET /v1/halts/agents", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := tenancy.From(r.Context())
		if err != nil {
			err = errors.Join(ErrForbidden, err)
		} else {
			err = c.authorize(r.Context(), "agent.read", p, "")
		}
		reply(w, http.StatusOK, map[string]any{"agents": view.AgentHalts(p.TenantID, p.EnvironmentID)}, err)
	})))
	mux.Handle("POST /v1/halts/agents/{name}", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if why, ok := reason(w, r); ok {
			rc, err := c.HaltAgent(r.Context(), r.PathValue("name"), why)
			reply(w, http.StatusAccepted, rc, err)
		}
	})))
	mux.Handle("POST /v1/halts/agents/{name}/resume", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if why, ok := reason(w, r); ok {
			err := c.ResumeAgent(r.Context(), r.PathValue("name"), why)
			reply(w, http.StatusOK, map[string]string{"agent": "resumed"}, err)
		}
	})))
	mux.Handle("POST /v1/halts/global", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if why, ok := reason(w, r); ok {
			rc, err := c.HaltGlobal(r.Context(), why)
			reply(w, http.StatusAccepted, rc, err)
		}
	})))
	mux.Handle("POST /v1/halts/global/lifts", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if why, ok := reason(w, r); ok {
			lr, err := c.RequestLift(r.Context(), why)
			reply(w, http.StatusCreated, lr, err)
		}
	})))
	mux.Handle("POST /v1/halts/global/lifts/{id}/confirm", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := c.ConfirmLift(r.Context(), r.PathValue("id"))
		reply(w, http.StatusOK, map[string]string{"global": "resumed"}, err)
	})))
	mux.Handle("GET /v1/halts/status", authn(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		st := map[string]string{"global": "running"}
		if err := view.Check(""); err != nil {
			st = map[string]string{"global": "halted", "why": err.Error()}
		}
		httpx.WriteJSON(w, http.StatusOK, st)
	})))
}

func errBody(msg string) map[string]any {
	return map[string]any{"error": map[string]string{"message": msg}}
}

func reply(w http.ResponseWriter, ok int, v any, err error) {
	switch {
	case err == nil:
		httpx.WriteJSON(w, ok, v)
	case errors.Is(err, ErrBadRequest):
		httpx.WriteJSON(w, http.StatusBadRequest, errBody("invalid request"))
	case errors.Is(err, ErrNotFound):
		httpx.WriteJSON(w, http.StatusNotFound, errBody("not found"))
	case errors.Is(err, ErrForbidden):
		httpx.WriteJSON(w, http.StatusForbidden, errBody("not permitted"))
	default:
		httpx.WriteJSON(w, http.StatusServiceUnavailable, errBody("unavailable"))
	}
}
