package release

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release/github"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// Errors. HTTP maps them; unknown tenants, bindings and bad credentials are one error.
var (
	ErrUnauthorized = errors.New("release: unauthorized")
	ErrForbidden    = errors.New("release: not permitted")
	ErrInvalid      = errors.New("release: invalid request")
	ErrNotFound     = errors.New("release: not found")
	ErrConflict     = errors.New("release: conflict")
	ErrReplay       = errors.New("release: delivery already processed")
	ErrGate         = errors.New("release: promotion gate not met")
	ErrVerify       = errors.New("release: stored bundle failed verification")
)

// PromotionTTL is how long a promotion waits for its approvals.
const PromotionTTL = 24 * time.Hour

// Authorizer is satisfied by *authz.Authorizer.
type Authorizer interface {
	Authorize(ctx context.Context, action string, res authz.Resource) (authz.Decision, error)
}

// TokenVerifier is satisfied by *github.Verifier.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (github.Claims, error)
}

// Service is the release pipeline. The release key signs bundles and the prompts and tool
// manifests it materializes; Trusted must contain its public half (and may hold retired keys
// whose bundles remain deployable).
type Service struct {
	DB      tenancy.Beginner
	Authz   Authorizer
	Tools   *tools.Registry   // must trust KeyID
	Prompts *prompts.Registry // must trust KeyID
	Trusted signing.Keyring
	KeyID   string
	Key     ed25519.PrivateKey
	Actions TokenVerifier
	Getenv  func(string) string
	Now     func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Check reports a misconfigured service; agentgw calls it at start-up (fail closed).
func (s *Service) Check() error {
	switch {
	case s.DB == nil || s.Authz == nil || s.Tools == nil || s.Prompts == nil || s.Actions == nil || s.Getenv == nil:
		return errors.New("release: DB, Authz, registries, Actions verifier and Getenv are required")
	case len(s.Key) != ed25519.PrivateKeySize || s.KeyID == "":
		return errors.New("release: release key missing")
	}
	pub, _ := s.Key.Public().(ed25519.PublicKey)
	for name, ring := range map[string]signing.Keyring{"trusted": s.Trusted, "tools": s.Tools.Keys, "prompts": s.Prompts.Keys} {
		if k, ok := ring[s.KeyID]; !ok || !pub.Equal(k) {
			return fmt.Errorf("release: %s keyring does not trust release key %q", name, s.KeyID)
		}
	}
	return nil
}

// zeroEnv scopes tenant-level system work (bindings, deliveries, pushes, bundles).
const zeroEnv = "00000000-0000-0000-0000-000000000000"

// systemCtx is the platform's own principal for a tenant, used for GitHub-originated work
// after the request authenticated (HMAC or Actions OIDC) against a binding of that tenant.
func systemCtx(ctx context.Context, tenant, env, kind string) context.Context {
	return tenancy.WithPrincipal(ctx, tenancy.Principal{
		Issuer: "surya://release", Subject: "github", TenantID: tenant, EnvironmentID: env, EnvKind: kind,
	})
}

// authorize checks action on the caller's own environment.
func (s *Service) authorize(ctx context.Context, action, requestedBy string) (tenancy.Principal, error) {
	p, err := tenancy.From(ctx)
	if err != nil {
		return p, err
	}
	res := authz.Resource{TenantID: p.TenantID, EnvironmentID: p.EnvironmentID, EnvKind: p.EnvKind, RequestedBy: requestedBy}
	if _, err := s.Authz.Authorize(ctx, action, res); err != nil {
		return p, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	return p, nil
}
