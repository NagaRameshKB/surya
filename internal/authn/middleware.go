package authn

import (
	"net/http"
	"strings"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Middleware authenticates every request. Requests without a valid bearer token get 401 and
// never reach next. The verified principal is the only source of tenant/environment scope.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="surya"`)
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		p, err := v.Verify(r.Context(), token)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="surya", error="invalid_token"`)
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(tenancy.WithPrincipal(r.Context(), p)))
	})
}
