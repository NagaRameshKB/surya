package authn

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Config pins exactly one issuer and audience.
type Config struct {
	IssuerURL      string   // must equal the token's iss and the discovery document's issuer
	Audience       string   // must appear in the token's aud
	RefuseAudience []string // a token that also names one of these is refused (tokens for one purpose only)
	AllowedClients []string // if non-empty, the token's client (azp, else client_id) must be one of these
	Algorithms     []string // token signature algorithms; empty = AllowedAlgs (see Algs)
	// Claim names; defaults are used when empty.
	TenantClaim, EnvClaim, EnvKindClaim, RolesClaim string
	// ClaimsFromGroups, when set, reads tenant, environment, environment kind and roles from
	// prefixed entries of the groups claim instead (an IdP that cannot add custom claims:
	// the quick start's Dex). Only a process started with -development may set it.
	ClaimsFromGroups *GroupClaims
	// Development is the process's -development flag; New refuses ClaimsFromGroups without it.
	Development bool
}

// ErrGroupsNeedDevelopment: claims_from_groups is configured in a production process.
var ErrGroupsNeedDevelopment = errors.New("authn: oidc.claims_from_groups is for the quick start only " +
	"and needs -development")

// AllowedAlgs is the default asymmetric signature allowlist; "none" and HMAC are never accepted.
var AllowedAlgs = []string{oidc.RS256, oidc.ES256, oidc.EdDSA}

// SupportedAlgs is every algorithm an operator may configure: asymmetric JOSE algorithms only.
// When post-quantum JOSE algorithms are standardised and supported they are added here (issue 11).
var SupportedAlgs = []string{
	oidc.RS256, oidc.RS384, oidc.RS512, oidc.PS256, oidc.PS384, oidc.PS512,
	oidc.ES256, oidc.ES384, oidc.ES512, oidc.EdDSA,
}

// Algs returns the configured allowlist, or AllowedAlgs when none is configured. An algorithm
// outside SupportedAlgs (HS*, none, a typo) fails closed.
func Algs(configured []string) ([]string, error) {
	if len(configured) == 0 {
		return AllowedAlgs, nil
	}
	for _, a := range configured {
		if !slices.Contains(SupportedAlgs, a) {
			return nil, fmt.Errorf("authn: algorithm %q is not an allowed asymmetric JOSE algorithm", a)
		}
	}
	return slices.Clone(configured), nil
}

// ErrUnauthenticated wraps every verification failure.
var ErrUnauthenticated = errors.New("authn: unauthenticated")

// Verifier validates bearer tokens for one issuer.
type Verifier struct {
	cfg Config
	v   *oidc.IDTokenVerifier
}

// New discovers the issuer's keys (OpenID Connect Discovery) and builds a Verifier.
func New(ctx context.Context, cfg Config) (*Verifier, error) {
	if cfg.IssuerURL == "" || cfg.Audience == "" {
		return nil, errors.New("authn: issuer and audience are required")
	}
	if cfg.ClaimsFromGroups != nil && !cfg.Development {
		return nil, ErrGroupsNeedDevelopment
	}
	algs, err := Algs(cfg.Algorithms)
	if err != nil {
		return nil, err
	}
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("authn: discovery: %w", err)
	}
	return newWithKeySet(cfg, provider.Verifier(&oidc.Config{
		ClientID: cfg.Audience, SupportedSigningAlgs: algs,
	})), nil
}

func newWithKeySet(cfg Config, v *oidc.IDTokenVerifier) *Verifier {
	def := func(s *string, d string) {
		if *s == "" {
			*s = d
		}
	}
	def(&cfg.TenantClaim, "surya_tenant")
	def(&cfg.EnvClaim, "surya_env")
	def(&cfg.EnvKindClaim, "surya_env_kind")
	def(&cfg.RolesClaim, "surya_roles")
	return &Verifier{cfg: cfg, v: v}
}

// Verify checks signature, issuer, audience, expiry and claim shape, and returns the principal.
func (v *Verifier) Verify(ctx context.Context, raw string) (tenancy.Principal, error) {
	tok, err := v.v.Verify(ctx, raw)
	if err != nil {
		return tenancy.Principal{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	for _, a := range v.cfg.RefuseAudience {
		if slices.Contains(tok.Audience, a) {
			return tenancy.Principal{}, fmt.Errorf("%w: the token is also valid for %q", ErrUnauthenticated, a)
		}
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return tenancy.Principal{}, fmt.Errorf("%w: claims: %v", ErrUnauthenticated, err)
	}
	// A configured client allowlist is enforced on every token: one that names no client at
	// all (no azp, and no RFC 9068 client_id) is refused rather than let through.
	if len(v.cfg.AllowedClients) > 0 {
		client, ok := claims["azp"].(string)
		if !ok {
			client, _ = claims["client_id"].(string)
		}
		if client == "" || !slices.Contains(v.cfg.AllowedClients, client) {
			return tenancy.Principal{}, fmt.Errorf("%w: client %q not allowed", ErrUnauthenticated, client)
		}
	}
	p := tenancy.Principal{
		Issuer:        tok.Issuer,
		Subject:       tok.Subject,
		TenantID:      str(claims, v.cfg.TenantClaim),
		EnvironmentID: str(claims, v.cfg.EnvClaim),
		EnvKind:       str(claims, v.cfg.EnvKindClaim),
		Roles:         strs(claims, v.cfg.RolesClaim),
		ACR:           str(claims, "acr"),
	}
	if g := v.cfg.ClaimsFromGroups; g != nil {
		if err := g.apply(claims, &p, v.cfg); err != nil {
			return tenancy.Principal{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
		}
	}
	// Only the in-process orchestrator is agent_runtime: the role speaks for the person who
	// started a run, so no token may carry it, whatever the identity provider says.
	if p.HasRole(tenancy.RoleAgentRuntime) {
		return tenancy.Principal{}, fmt.Errorf("%w: a token cannot hold %s", ErrUnauthenticated, tenancy.RoleAgentRuntime)
	}
	if err := p.Validate(); err != nil {
		return tenancy.Principal{}, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	return p, nil
}

func str(c map[string]any, k string) string {
	s, _ := c[k].(string)
	return s
}

func strs(c map[string]any, k string) []string {
	raw, _ := c[k].([]any)
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		if s, ok := r.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
