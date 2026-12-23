package tenancy

import (
	"context"
	"errors"
	"regexp"
)

// ErrNoPrincipal is returned whenever scoped work is attempted without a verified principal.
var ErrNoPrincipal = errors.New("tenancy: no verified principal in context")

// ErrInvalidPrincipal is returned for a principal whose identifiers are malformed.
var ErrInvalidPrincipal = errors.New("tenancy: invalid principal")

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// RoleAgentRuntime is the orchestrator's own identity. It exists only in process: authn refuses
// every token that carries it.
const RoleAgentRuntime = "agent_runtime"

// Principal is the verified identity and scope of a caller. It is built only by authn from a
// verified token, never from request headers or bodies.
type Principal struct {
	Issuer        string
	Subject       string
	TenantID      string // UUID
	EnvironmentID string // UUID
	EnvKind       string // dev | testing | custom | prod
	Roles         []string
	ACR           string // authentication context class, e.g. "mfa"
}

// Actor is the audit identity "<issuer>#<subject>".
func (p Principal) Actor() string { return p.Issuer + "#" + p.Subject }

// Validate rejects principals that could not safely scope a query.
func (p Principal) Validate() error {
	if p.Subject == "" || p.Issuer == "" {
		return ErrInvalidPrincipal
	}
	if !uuidRE.MatchString(p.TenantID) || !uuidRE.MatchString(p.EnvironmentID) {
		return ErrInvalidPrincipal
	}
	switch p.EnvKind {
	case "dev", "testing", "custom", "prod":
		return nil
	}
	return ErrInvalidPrincipal
}

// HasRole reports whether the principal holds role r.
func (p Principal) HasRole(r string) bool {
	for _, x := range p.Roles {
		if x == r {
			return true
		}
	}
	return false
}

type ctxKey struct{}

// WithPrincipal returns a context carrying p. It panics on nothing; invalid principals are
// rejected later by From.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// From returns the validated principal or an error. Callers must not proceed on error.
func From(ctx context.Context) (Principal, error) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	if !ok {
		return Principal{}, ErrNoPrincipal
	}
	if err := p.Validate(); err != nil {
		return Principal{}, err
	}
	return p, nil
}
