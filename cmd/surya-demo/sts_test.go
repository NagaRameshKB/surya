package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func form(t *testing.T, h http.Handler, path string, v url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func mcpCall(h http.Handler, bearer string) int {
	req := httptest.NewRequest(http.MethodPost, "/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_metrics","arguments":{"service":"search"}}}`))
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// TestDemoTokenService: with -sts-clients, /mcp serves only live tokens the demo token
// service issued; a revoked or expired token, or none, is refused.
func TestDemoTokenService(t *testing.T) {
	now := time.Now()
	tokens := newSTS([]string{"surya-agentgw"})
	tokens.now = func() time.Time { return now }
	h := mcpHandler(quiet, tokens)
	exchange := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"surya-agentgw"},
		"subject_token": {"workload"}, "audience": {stsAudience}, "scope": {"demo-ops/read_metrics"},
	}
	issue := func() string {
		rec := form(t, h, "/sts/token", exchange)
		var r struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &r) != nil || r.AccessToken == "" || r.ExpiresIn != 30 {
			t.Fatalf("issue: %d %s", rec.Code, rec.Body)
		}
		return r.AccessToken
	}
	tok := issue()
	if c := mcpCall(h, tok); c != http.StatusOK {
		t.Fatalf("live token: %d", c)
	}
	for name, bearer := range map[string]string{"no token": "", "unknown token": "demo-forged"} {
		if c := mcpCall(h, bearer); c != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, c)
		}
	}
	if rec := form(t, h, "/sts/revoke", url.Values{"client_id": {"surya-agentgw"}, "token": {tok}}); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if c := mcpCall(h, tok); c != http.StatusUnauthorized {
		t.Errorf("revoked token served: %d", c)
	}
	old := issue()
	now = now.Add(stsLifetime)
	if c := mcpCall(h, old); c != http.StatusUnauthorized {
		t.Errorf("expired token served: %d", c)
	}
	issue() // prunes the expired token
	if len(tokens.tokens) != 1 {
		t.Errorf("expired tokens kept: %d", len(tokens.tokens))
	}
	for name, v := range map[string]url.Values{
		"other client":   {"client_id": {"intruder"}},
		"wrong audience": {"audience": {"payments"}},
		"no subject":     {"subject_token": {""}},
		"wrong grant":    {"grant_type": {"client_credentials"}},
	} {
		bad := url.Values{}
		for k, vs := range exchange {
			bad[k] = vs
		}
		for k, vs := range v {
			bad[k] = vs
		}
		if rec := form(t, h, "/sts/token", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := form(t, h, "/sts/revoke", url.Values{"client_id": {"intruder"}, "token": {old}}); rec.Code != http.StatusUnauthorized {
		t.Errorf("revoke by another client: %d", rec.Code)
	}
	if c := mcpCall(mcpHandler(quiet, nil), ""); c != http.StatusOK {
		t.Errorf("without -sts-clients /mcp needs no token: %d", c)
	}
}
