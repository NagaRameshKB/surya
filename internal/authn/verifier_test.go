package authn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

const (
	tenantA = "11111111-1111-4111-8111-111111111111"
	envA    = "22222222-2222-4222-8222-222222222222"
	aud     = "surya-api"
)

type issuer struct {
	srv *httptest.Server
	key *rsa.PrivateKey
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{key: key}
	mux := http.NewServeMux()
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": is.srv.URL, "jwks_uri": is.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	return is
}

func (is *issuer) claims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": is.srv.URL, "sub": "alice", "aud": []string{aud},
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"surya_tenant": tenantA, "surya_env": envA, "surya_env_kind": "testing",
		"surya_roles": []any{"developer", 7}, "acr": "mfa",
	}
}

func (is *issuer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: is.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(sig).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func unsigned(t *testing.T, header map[string]any, claims map[string]any, sig []byte) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc(h) + "." + enc(c) + "." + enc(sig)
}

func newVerifier(t *testing.T, is *issuer, cfg Config) *Verifier {
	t.Helper()
	if cfg.IssuerURL == "" {
		cfg.IssuerURL = is.srv.URL
	}
	cfg.Audience = aud
	v, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifyGoodToken(t *testing.T) {
	is := newIssuer(t)
	p, err := newVerifier(t, is, Config{}).Verify(context.Background(), is.sign(t, is.claims()))
	if err != nil {
		t.Fatal(err)
	}
	want := tenancy.Principal{
		Issuer: is.srv.URL, Subject: "alice", TenantID: tenantA,
		EnvironmentID: envA, EnvKind: "testing", Roles: []string{"developer"}, ACR: "mfa",
	}
	if p.Actor() != want.Actor() || p.TenantID != tenantA || !p.HasRole("developer") || p.HasRole("7") {
		t.Fatalf("principal %+v", p)
	}
}

func TestAllowedClientsAcceptNamedClients(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is, Config{AllowedClients: []string{"console"}})
	for _, k := range []string{"azp", "client_id"} {
		c := is.claims()
		c[k] = "console"
		if _, err := v.Verify(context.Background(), is.sign(t, c)); err != nil {
			t.Errorf("%s console refused: %v", k, err)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	is := newIssuer(t)
	other := newIssuer(t)
	v := newVerifier(t, is, Config{AllowedClients: []string{"console"}})
	pub, _ := x509.MarshalPKIXPublicKey(&is.key.PublicKey)
	// Every case names the allowed client, so it is refused for its own reason only.
	mut := func(f func(map[string]any)) map[string]any { c := is.claims(); c["azp"] = "console"; f(c); return c }
	cases := map[string]string{
		"wrong issuer":      is.sign(t, mut(func(c map[string]any) { c["iss"] = "https://evil.example" })),
		"foreign key":       other.sign(t, mut(func(c map[string]any) { c["iss"] = is.srv.URL })),
		"wrong audience":    is.sign(t, mut(func(c map[string]any) { c["aud"] = []string{"other-api"} })),
		"expired":           is.sign(t, mut(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() })),
		"missing tenant":    is.sign(t, mut(func(c map[string]any) { delete(c, "surya_tenant") })),
		"bad tenant uuid":   is.sign(t, mut(func(c map[string]any) { c["surya_tenant"] = "' OR 1=1 --" })),
		"bad env kind":      is.sign(t, mut(func(c map[string]any) { c["surya_env_kind"] = "staging" })),
		"missing env":       is.sign(t, mut(func(c map[string]any) { delete(c, "surya_env") })),
		"azp not allowed":   is.sign(t, mut(func(c map[string]any) { c["azp"] = "rogue-client" })),
		"no client named":   is.sign(t, mut(func(c map[string]any) { delete(c, "azp") })), // L9
		"azp not a string":  is.sign(t, mut(func(c map[string]any) { c["azp"] = []any{"console"} })),
		"orchestrator role": is.sign(t, mut(func(c map[string]any) { c["surya_roles"] = []string{"agent_client", "agent_runtime"} })),
		"alg none":          unsigned(t, map[string]any{"alg": "none", "typ": "JWT"}, mut(func(map[string]any) {}), nil),
		"hs256 confusion":   unsigned(t, map[string]any{"alg": "HS256", "kid": "k1"}, mut(func(map[string]any) {}), pub),
		"garbage":           "not.a.jwt",
		"tampered payload":  tamper(is.sign(t, mut(func(map[string]any) {}))),
	}
	for name, tok := range cases {
		if _, err := v.Verify(context.Background(), tok); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: want ErrUnauthenticated, got %v", name, err)
		}
	}
}

// tamper swaps the tenant claim while keeping the original signature.
func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c map[string]any
	_ = json.Unmarshal(raw, &c)
	c["surya_tenant"] = "33333333-3333-4333-8333-333333333333"
	b, _ := json.Marshal(c)
	parts[1] = base64.RawURLEncoding.EncodeToString(b)
	return strings.Join(parts, ".")
}

func TestNewRequiresConfig(t *testing.T) {
	if _, err := New(context.Background(), Config{IssuerURL: "https://x"}); err == nil {
		t.Error("missing audience must fail")
	}
	if _, err := New(context.Background(), Config{IssuerURL: "http://127.0.0.1:1", Audience: aud}); err == nil {
		t.Error("unreachable issuer must fail discovery")
	}
}

func TestMiddleware(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is, Config{})
	var got tenancy.Principal
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = tenancy.From(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	do := func(auth string, hdr map[string]string) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		for k, val := range hdr {
			r.Header.Set(k, val)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := do("", nil); c != http.StatusUnauthorized {
		t.Errorf("no token: %d", c)
	}
	if c := do("Basic abc", nil); c != http.StatusUnauthorized {
		t.Errorf("basic auth: %d", c)
	}
	if c := do("Bearer bogus", nil); c != http.StatusUnauthorized {
		t.Errorf("bad token: %d", c)
	}
	spoof := map[string]string{"X-Surya-Tenant": "33333333-3333-4333-8333-333333333333"}
	if c := do("Bearer "+is.sign(t, is.claims()), spoof); c != http.StatusNoContent {
		t.Fatalf("good token: %d", c)
	}
	if got.TenantID != tenantA {
		t.Errorf("tenant must come from the token, got %s", got.TenantID)
	}
}

func TestConfiguredAlgorithms(t *testing.T) {
	for _, bad := range [][]string{{"HS256"}, {"none"}, {"RS256", "HS512"}, {"rs256"}, {"ML-DSA-65"}} {
		if _, err := Algs(bad); err == nil {
			t.Errorf("Algs(%v) accepted", bad)
		}
		if _, err := New(context.Background(), Config{IssuerURL: "https://x", Audience: aud, Algorithms: bad}); err == nil {
			t.Errorf("New with %v accepted", bad)
		}
	}
	if got, err := Algs(nil); err != nil || len(got) != len(AllowedAlgs) {
		t.Errorf("default = %v, %v", got, err)
	}
	is := newIssuer(t)
	tok := is.sign(t, is.claims())
	if _, err := newVerifier(t, is, Config{Algorithms: []string{"PS256", "RS256"}}).Verify(context.Background(), tok); err != nil {
		t.Errorf("RS256 token refused with RS256 allowed: %v", err)
	}
	if _, err := newVerifier(t, is, Config{Algorithms: []string{"ES384"}}).Verify(context.Background(), tok); err == nil {
		t.Error("RS256 token accepted with only ES384 allowed")
	}
}

// A token for one purpose only is refused when it also names an audience of another purpose.
func TestRefuseAudience(t *testing.T) {
	is := newIssuer(t)
	v := newVerifier(t, is, Config{RefuseAudience: []string{"login"}})
	for _, c := range []struct {
		aud []string
		ok  bool
	}{{[]string{aud}, true}, {[]string{aud, "other"}, true}, {[]string{aud, "login"}, false}, {[]string{"login"}, false}} {
		claims := is.claims()
		claims["aud"] = c.aud
		if _, err := v.Verify(context.Background(), is.sign(t, claims)); (err == nil) != c.ok || !c.ok && !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("audience %v: %v", c.aud, err)
		}
	}
}
