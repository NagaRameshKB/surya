package hitl

import (
	"errors"
	"net/http"

	"github.com/NagaRameshKB/surya/internal/httpx"
)

// Routes registers the approvals API on mux behind authn:
//
//	GET  /v1/approvals                 pending approvals in the caller's environment
//	GET  /v1/approvals/{id}            one approval
//	POST /v1/approvals/{id}/decision   {"approve": bool, "reason": "..."}
//	GET  /v1/runs/{run}/approvals/{id} the requester's view while waiting (?wait=0..30 s)
func (s *Store) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	mux.Handle("GET /v1/runs/{run}/approvals/{id}", authn(http.HandlerFunc(s.statusRoute)))
	mux.Handle("GET /v1/approvals", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list, err := s.Pending(r.Context())
		if err != nil {
			writeErr(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"approvals": list})
	})))
	mux.Handle("GET /v1/approvals/{id}", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a, err := s.Get(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, a)
	})))
	mux.Handle("POST /v1/approvals/{id}/decision", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Approve *bool  `json:"approve"`
			Reason  string `json:"reason"`
		}
		if err := httpx.DecodeJSON(w, r, 4096, &body); err != nil || body.Approve == nil || len(body.Reason) > 1024 {
			httpx.WriteJSON(w, http.StatusBadRequest, errBody("invalid request"))
			return
		}
		a, err := s.Decide(r.Context(), r.PathValue("id"), *body.Approve, body.Reason)
		if err != nil {
			writeErr(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, a)
	})))
}

func errBody(msg string) map[string]any {
	return map[string]any{"error": map[string]string{"message": msg}}
}

// writeErr maps store errors without echoing internals. Unknown and other-environment ids
// are indistinguishable (404).
func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		httpx.WriteJSON(w, http.StatusNotFound, errBody("not found"))
	case errors.Is(err, ErrForbidden):
		httpx.WriteJSON(w, http.StatusForbidden, errBody("not permitted"))
	case errors.Is(err, ErrDecided), errors.Is(err, ErrExpired):
		httpx.WriteJSON(w, http.StatusConflict, errBody("approval is no longer pending"))
	default:
		httpx.WriteJSON(w, http.StatusServiceUnavailable, errBody("unavailable"))
	}
}
