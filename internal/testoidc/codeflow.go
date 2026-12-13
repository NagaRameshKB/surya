package testoidc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
)

// codeFlow is a minimal authorization-code + PKCE (S256) login for browser tests: every
// authorization request signs in as the configured claims, without a login page.
type codeFlow struct {
	t        testing.TB
	clientID string
	aud      string
	mu       sync.Mutex
	claims   map[string]any
	codes    map[string]pending
	n        int
	redirect string // the one registered redirect URI (AllowRedirect); exact match only
}

type pending struct{ challenge, redirect string }

// EnableCodeFlow lets clientID sign in at /authorize as claims and redeem the code at /token
// for an access token with audience aud. SetLogin changes who signs in next.
func (is *Issuer) EnableCodeFlow(t testing.TB, clientID, aud string, claims map[string]any) {
	is.flow = &codeFlow{t: t, clientID: clientID, aud: aud, claims: claims, codes: map[string]pending{}}
}

// AllowRedirect registers the client's redirect URI. Like a real IdP, /authorize accepts only
// an exact match, so it can never be used as an open redirect.
func (is *Issuer) AllowRedirect(uri string) {
	is.flow.mu.Lock()
	defer is.flow.mu.Unlock()
	is.flow.redirect = uri
}

// SetLogin changes the claims of the next sign-in.
func (is *Issuer) SetLogin(claims map[string]any) {
	is.flow.mu.Lock()
	defer is.flow.mu.Unlock()
	is.flow.claims = claims
}

func (is *Issuer) authorize(w http.ResponseWriter, r *http.Request) {
	f, q := is.flow, r.URL.Query()
	if f == nil || q.Get("client_id") != f.clientID || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("redirect_uri") == "" {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	registered := f.redirect
	if registered == "" || q.Get("redirect_uri") != registered {
		f.mu.Unlock()
		http.Error(w, "invalid_request: unregistered redirect_uri", http.StatusBadRequest)
		return
	}
	f.n++
	code := "code-" + strconv.Itoa(f.n)
	f.codes[code] = pending{challenge: q.Get("code_challenge"), redirect: registered}
	f.mu.Unlock()
	back, err := url.Parse(registered)
	if err != nil {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	v := back.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	v.Set("iss", is.URL)
	back.RawQuery = v.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (is *Issuer) token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	f := is.flow
	if f == nil || r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	p, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code")) // one use
	claims := f.claims
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != f.clientID ||
		r.PostForm.Get("redirect_uri") != p.redirect || base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": is.Token(f.t, f.aud, claims), "token_type": "Bearer", "expires_in": 300,
	})
}
