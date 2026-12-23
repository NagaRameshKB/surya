package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Demo token service (mcp -sts): a stand-in for the OAuth 2.0 Token Exchange (RFC 8693) and
// revocation (RFC 7009) endpoints a real secret backend offers, so the soak issues and
// revokes a task-scoped credential on every governed tool call. With it, /mcp accepts only a
// bearer token it issued that is neither revoked nor expired. Development material only.
const (
	stsAudience = "demo-ops"
	stsLifetime = 30 * time.Second // below the shortest lease (60 s): the broker refuses longer
)

type sts struct {
	mu      sync.Mutex
	clients map[string]bool
	tokens  map[string]time.Time // live token -> expiry
	now     func() time.Time
}

func newSTS(clientIDs []string) *sts {
	s := &sts{clients: map[string]bool{}, tokens: map[string]time.Time{}, now: time.Now}
	for _, c := range clientIDs {
		s.clients[c] = true
	}
	return s
}

func (s *sts) routes(mux *http.ServeMux, log *slog.Logger) {
	mux.HandleFunc("POST /sts/token", func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || !s.clients[r.PostForm.Get("client_id")] ||
			r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
			r.PostForm.Get("subject_token") == "" || r.PostForm.Get("audience") != stsAudience {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		tok := "demo-" + hex.EncodeToString(b)
		s.mu.Lock()
		s.prune()
		s.tokens[tok] = s.now().Add(stsLifetime)
		s.mu.Unlock()
		log.Info("sts issue", "scope", r.PostForm.Get("scope"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{ // #nosec G101 -- RFC 8693 field names; the token is random
			"access_token": tok, "token_type": "Bearer", "expires_in": int(stsLifetime / time.Second),
			"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
		})
	})
	mux.HandleFunc("POST /sts/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || !s.clients[r.PostForm.Get("client_id")] {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		delete(s.tokens, r.PostForm.Get("token")) // RFC 7009: unknown tokens are not an error
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
}

// valid reports whether the request carries a live token this service issued.
func (s *sts) valid(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.tokens[tok]
	return ok && s.now().Before(exp)
}

// prune drops expired tokens (callers hold mu), so a long soak keeps a bounded map.
func (s *sts) prune() {
	now := s.now()
	for t, exp := range s.tokens {
		if !now.Before(exp) {
			delete(s.tokens, t)
		}
	}
}
