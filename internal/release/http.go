package release

import (
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/release/github"
)

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Routes registers the release API on mux. GitHub-facing routes authenticate themselves
// (HMAC; Actions OIDC); the rest are behind authn:
//
//	POST /v1/github/webhooks/{tenant}/{binding}     push deliveries (X-Hub-Signature-256)
//	POST /v1/github/bundles/{tenant}/{binding}      bundle upload (Bearer = Actions OIDC token)
//	GET  /v1/github/bindings                        POST /v1/github/bindings (github.bind)
//	GET  /v1/releases                               history of the caller's environment
//	POST /v1/releases/affected {"digest"}           agents of other packs that would lose a tool
//	POST /v1/releases/promotions {"digest"}         GET /v1/releases/promotions
//	POST /v1/releases/promotions/{id}/approve       POST /v1/releases/rollback {"digest"}
//	GET  /v1/releases/promotions/{id}/review        what changes for each agent (release.review)
//	POST /v1/releases/promotions/{id}/review        the security review's approval (agent.review)
//	POST /v1/releases/promotions/{id}/reject {"reason"}
//	GET  /v1/agents/{name}/review                   what runs in production, for a renewal
//	POST /v1/agents/{name}/review {"digest"}        renew the review of what runs (agent.review)
func (s *Service) Routes(mux *http.ServeMux, authn func(http.Handler) http.Handler) {
	mux.HandleFunc("POST /v1/github/webhooks/{tenant}/{binding}", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, github.MaxWebhookBytes))
		if err != nil {
			WriteError(w, ErrInvalid)
			return
		}
		res, err := s.Webhook(r.Context(), Delivery{
			Tenant: r.PathValue("tenant"), Binding: r.PathValue("binding"), Event: r.Header.Get("X-GitHub-Event"),
			ID: r.Header.Get("X-GitHub-Delivery"), Signature: r.Header.Get("X-Hub-Signature-256"), Body: body,
		})
		reply(w, http.StatusAccepted, res, err)
	})
	mux.HandleFunc("POST /v1/github/bundles/{tenant}/{binding}", func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || tok == "" {
			WriteError(w, ErrUnauthorized)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*bundle.MaxBytes))
		if err != nil {
			WriteError(w, ErrInvalid)
			return
		}
		acc, err := s.Submit(r.Context(), r.PathValue("tenant"), r.PathValue("binding"), tok, raw)
		reply(w, http.StatusCreated, acc, err)
	})
	mux.Handle("GET /v1/github/bindings", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list, err := s.Bindings(r.Context())
		reply(w, http.StatusOK, map[string]any{"bindings": list}, err)
	})))
	mux.Handle("POST /v1/github/bindings", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in Binding
		if err := httpx.DecodeJSON(w, r, 4096, &in); err != nil {
			WriteError(w, ErrInvalid)
			return
		}
		b, err := s.Bind(r.Context(), in)
		reply(w, http.StatusCreated, b, err)
	})))
	mux.Handle("GET /v1/releases", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list, err := s.History(r.Context())
		reply(w, http.StatusOK, map[string]any{"releases": list}, err)
	})))
	mux.Handle("GET /v1/releases/promotions", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list, err := s.Promotions(r.Context())
		reply(w, http.StatusOK, map[string]any{"promotions": list}, err)
	})))
	mux.Handle("POST /v1/releases/affected", authn(digestHandler(func(r *http.Request, d string) (any, error) {
		list, err := s.Affected(r.Context(), d)
		return map[string]any{"affected": list}, err
	})))
	mux.Handle("POST /v1/releases/promotions", authn(digestHandler(func(r *http.Request, d string) (any, error) {
		return s.Promote(r.Context(), d)
	})))
	mux.Handle("POST /v1/releases/promotions/{id}/approve", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pr, err := s.Approve(r.Context(), r.PathValue("id"))
		reply(w, http.StatusOK, pr, err)
	})))
	mux.Handle("GET /v1/releases/promotions/{id}/review", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, err := s.Review(r.Context(), r.PathValue("id"))
		reply(w, http.StatusOK, page, err)
	})))
	mux.Handle("POST /v1/releases/promotions/{id}/review", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pr, err := s.ApproveReview(r.Context(), r.PathValue("id"))
		reply(w, http.StatusOK, pr, err)
	})))
	mux.Handle("POST /v1/releases/promotions/{id}/reject", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Reason string `json:"reason"`
		}
		if err := httpx.DecodeJSON(w, r, 8192, &body); err != nil {
			WriteError(w, ErrInvalid)
			return
		}
		pr, err := s.Reject(r.Context(), r.PathValue("id"), body.Reason)
		reply(w, http.StatusOK, pr, err)
	})))
	mux.Handle("GET /v1/agents/{name}/review", authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, err := s.AgentReview(r.Context(), r.PathValue("name"))
		reply(w, http.StatusOK, page, err)
	})))
	mux.Handle("POST /v1/agents/{name}/review", authn(digestHandler(func(r *http.Request, d string) (any, error) {
		return s.RenewReview(r.Context(), r.PathValue("name"), d)
	})))
	mux.Handle("POST /v1/releases/rollback", authn(digestHandler(func(r *http.Request, d string) (any, error) {
		return s.Rollback(r.Context(), d)
	})))
}

// digestHandler decodes {"digest": "sha256:..."} and calls fn.
func digestHandler(fn func(*http.Request, string) (any, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Digest string `json:"digest"`
		}
		if err := httpx.DecodeJSON(w, r, 1024, &body); err != nil || !digestRE.MatchString(body.Digest) {
			WriteError(w, ErrInvalid)
			return
		}
		v, err := fn(r, body.Digest)
		reply(w, http.StatusOK, v, err)
	})
}

func reply(w http.ResponseWriter, status int, v any, err error) {
	if err != nil {
		WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, status, v)
}

func errBody(msg string) map[string]any {
	return map[string]any{"error": map[string]string{"message": msg}}
}

// WriteError maps errors without echoing internals; gate and conflict reasons are the caller's
// own data and are returned so that a release manager can act on them.
func WriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		w.Header().Set("WWW-Authenticate", `Bearer realm="surya"`)
		httpx.WriteJSON(w, http.StatusUnauthorized, errBody("unauthorized"))
	case errors.Is(err, ErrForbidden):
		httpx.WriteJSON(w, http.StatusForbidden, errBody("not permitted"))
	case errors.Is(err, ErrNotFound):
		httpx.WriteJSON(w, http.StatusNotFound, errBody("not found"))
	case errors.Is(err, ErrReplay):
		httpx.WriteJSON(w, http.StatusConflict, errBody("delivery already processed"))
	case errors.Is(err, ErrConflict), errors.Is(err, ErrGate):
		httpx.WriteJSON(w, http.StatusConflict, errBody(err.Error()))
	case errors.Is(err, ErrInvalid):
		httpx.WriteJSON(w, http.StatusBadRequest, errBody(err.Error()))
	case errors.Is(err, ErrVerify):
		httpx.WriteJSON(w, http.StatusUnprocessableEntity, errBody("stored bundle failed verification"))
	default:
		httpx.WriteJSON(w, http.StatusServiceUnavailable, errBody("unavailable"))
	}
}
