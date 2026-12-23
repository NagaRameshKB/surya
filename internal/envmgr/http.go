package envmgr

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/NagaRameshKB/surya/internal/httpx"
)

// MaxDocBytes bounds an environment document.
const MaxDocBytes = 64 << 10

// Routes registers the environment API on mux behind authn:
//
//	GET /v1/environments          the tenant's environments
//	PUT /v1/environments/{name}   apply an environment.v1 document (JSON) named {name}
//	POST /v1/environments/{name}/open   accept unregistered agents again: 202 for the first
//	                                    tenant admin, 200 when a second one completes it
func (m *Manager) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/environments", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list, err := m.List(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"environments": list})
	})))
	mux.Handle("PUT /v1/environments/{name}", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxDocBytes))
		var named struct {
			Name string `json:"name"`
		}
		if err != nil || json.Unmarshal(raw, &named) != nil || named.Name != r.PathValue("name") {
			httpx.WriteJSON(w, http.StatusBadRequest, errBody("invalid request"))
			return
		}
		e, created, err := m.Apply(r.Context(), raw)
		if err != nil {
			writeErr(w, err)
			return
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		httpx.WriteJSON(w, status, e)
	})))
	mux.Handle("POST /v1/environments/{name}/open", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		opened, err := m.Open(r.Context(), r.PathValue("name"))
		switch {
		case err != nil:
			writeErr(w, err)
		case opened:
			httpx.WriteJSON(w, http.StatusOK, map[string]string{"agent_registration": RegistrationReport})
		default:
			httpx.WriteJSON(w, http.StatusAccepted, map[string]string{"agent_registration": RegistrationRequired, "waiting_for": "a second tenant admin"})
		}
	})))
}

func errBody(msg string) map[string]any {
	return map[string]any{"error": map[string]string{"message": msg}}
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		httpx.WriteJSON(w, http.StatusBadRequest, errBody(err.Error()))
	case errors.Is(err, ErrForbidden):
		httpx.WriteJSON(w, http.StatusForbidden, errBody("not permitted"))
	case errors.Is(err, ErrNotFound):
		httpx.WriteJSON(w, http.StatusNotFound, errBody("not found"))
	default:
		httpx.WriteJSON(w, http.StatusServiceUnavailable, errBody("unavailable"))
	}
}
