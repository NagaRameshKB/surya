package agents

import (
	"errors"
	"net/http"

	"github.com/NagaRameshKB/surya/internal/httpx"
)

// Routes registers the login API on mux behind authn. The environment is the caller's own:
//
//	GET    /v1/agents/{name}/logins               the agent's logins
//	POST   /v1/agents/{name}/logins               {"subject", "issuer"?} bind (201; pending in prod)
//	POST   /v1/agents/{name}/logins/{id}/confirm  a security reviewer, prod only
//	DELETE /v1/agents/{name}/logins/{id}          end the login
func (s *Logins) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	handle(mux, authn, "GET /v1/agents/{name}/logins", http.StatusOK, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		list, err := s.List(r.Context(), r.PathValue("name"))
		return map[string]any{"logins": list}, err
	})
	handle(mux, authn, "POST /v1/agents/{name}/logins", http.StatusCreated, func(w http.ResponseWriter, r *http.Request) (any, error) {
		var body struct {
			Issuer  string `json:"issuer"`
			Subject string `json:"subject"`
		}
		if err := httpx.DecodeJSON(w, r, 4096, &body); err != nil {
			return nil, ErrInvalid
		}
		return s.Bind(r.Context(), r.PathValue("name"), body.Issuer, body.Subject)
	})
	handle(mux, authn, "POST /v1/agents/{name}/logins/{id}/confirm", http.StatusOK, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Confirm(r.Context(), r.PathValue("name"), r.PathValue("id"))
	})
	handle(mux, authn, "DELETE /v1/agents/{name}/logins/{id}", http.StatusOK, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return map[string]string{"removed": r.PathValue("id")}, s.Remove(r.Context(), r.PathValue("name"), r.PathValue("id"))
	})
}

// handle serves f's result as JSON with status, or its error, behind authn.
func handle(mux *http.ServeMux, authn func(http.Handler) http.Handler, pattern string, status int,
	f func(w http.ResponseWriter, r *http.Request) (any, error),
) {
	mux.Handle(pattern, authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, err := f(w, r)
		if err != nil {
			writeErr(w, err)
			return
		}
		httpx.WriteJSON(w, status, v)
	})))
}

func writeErr(w http.ResponseWriter, err error) {
	status, msg := http.StatusServiceUnavailable, "unavailable"
	switch {
	case errors.Is(err, ErrInvalid):
		status, msg = http.StatusBadRequest, "invalid request"
	case errors.Is(err, ErrForbidden):
		status, msg = http.StatusForbidden, "not permitted"
	case errors.Is(err, ErrNotFound):
		status, msg = http.StatusNotFound, "not found"
	case errors.Is(err, ErrConflict):
		status, msg = http.StatusConflict, "the login is taken, the agent has two logins already, or nothing waits for confirmation"
	}
	httpx.WriteJSON(w, status, map[string]any{"error": map[string]string{"message": msg}})
}
