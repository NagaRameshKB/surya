package console

import (
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/NagaRameshKB/surya/internal/httpx"
)

// csp is the console's content security policy: its own scripts and styles only, no inline
// code, no framing, and API calls only to this origin and the OIDC issuer.
func (s *Service) csp() string {
	connect := "'self'"
	// The issuer is https by the config schema; tests run an http issuer on loopback.
	if u, err := url.Parse(s.Issuer); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
		connect += " " + u.Scheme + "://" + u.Host
	}
	return "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
		"connect-src " + connect + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

// ui serves the built console from Static under /console/. Unknown paths without a file
// extension get index.html (client-side routes); anything else missing is 404.
func (s *Service) ui() http.Handler {
	files := http.FileServerFS(s.Static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", s.csp())
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/console")
		name = strings.TrimPrefix(name, "/")
		if name == "" {
			name = "index.html"
		}
		if _, err := fs.Stat(s.Static, name); err != nil {
			if !errors.Is(err, fs.ErrNotExist) || path.Ext(name) != "" {
				http.NotFound(w, r)
				return
			}
			name = "index.html"
		}
		if name == "index.html" {
			http.ServeFileFS(w, r, s.Static, "index.html")
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + name
		files.ServeHTTP(w, r2)
	})
}

// uiConfig gives the UI its OIDC public-client settings (no secrets: PKCE, no client secret)
// whether the gateway runs in development mode (the UI then shows a banner) and whether it
// serves the release API (the UI then shows the release manager).
func (s *Service) uiConfig(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, struct {
		Issuer      string   `json:"issuer"`
		ClientID    string   `json:"client_id"`
		Scopes      []string `json:"scopes,omitempty"`
		Development bool     `json:"development,omitempty"`
		Releases    bool     `json:"releases"`
	}{s.Issuer, s.ClientID, s.Scopes, s.Development, s.Releases})
}
