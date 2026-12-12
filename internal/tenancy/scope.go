package tenancy

import "context"

// InEnvironment returns ctx with the same principal scoped to another environment of the same
// tenant. Services use it only after authorizing a tenant-level action (environment.manage) or
// to read a promotion source that the target environment's configuration names; the tenant
// never changes, and the result still goes through WithTx and FORCE RLS.
func InEnvironment(ctx context.Context, envID, kind string) (context.Context, error) {
	p, err := From(ctx)
	if err != nil {
		return nil, err
	}
	p.EnvironmentID, p.EnvKind = envID, kind
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return WithPrincipal(ctx, p), nil
}
