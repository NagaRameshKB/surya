package authz

import (
	"context"
	"errors"
	"testing"
)

// TestEnvKindComesFromStoredState (GHSA-wg54): a token that claims "dev" for an environment
// stored as prod is refused, and a resource's kind is always the stored one, so prod rules
// (MFA, promotion-only deploys, non-prod principals kept off prod) cannot be skipped by
// passing the token's own kind through.
func TestEnvKindComesFromStoredState(t *testing.T) {
	const envProd = "55555555-5555-4555-8555-555555555555"
	a := newAuthz(t)
	kinds := map[string]string{envA: "prod", envProd: "prod"}
	fail := false
	a.Kinds = func(_ context.Context, tenant, env string) (string, error) {
		if fail {
			return "", errors.New("database down")
		}
		if k, ok := kinds[env]; ok && tenant == tenantA {
			return k, nil
		}
		return "", ErrUnknownEnvironment
	}
	// The PoC: kind claim "dev" on a stored-prod environment, no MFA.
	for _, action := range []string{"agent.deploy", "release.promote", "release.rollback"} {
		if d, err := a.Decide(ctxFor([]string{"tenant_admin", "developer", "release_manager"}, "dev", ""), action, res("dev")); err != nil || d.Allow {
			t.Fatalf("%s allowed with a dev kind claim on a prod environment: %+v %v", action, d, err)
		}
	}
	// A dev principal (stored dev) acting on a prod resource that the caller labelled dev.
	kinds[envA] = "dev"
	target := Resource{TenantID: tenantA, EnvironmentID: envProd, EnvKind: "dev"}
	if d, err := a.Decide(ctxFor([]string{"tenant_admin", "developer"}, "dev", "mfa"), "agent.deploy", target); err != nil || d.Allow {
		t.Fatalf("dev principal deployed to a stored-prod environment: %+v %v", d, err)
	}
	// Matching claims still work.
	if d, err := a.Decide(ctxFor([]string{"viewer"}, "dev", ""), "agent.read", res("dev")); err != nil || !d.Allow {
		t.Fatalf("consistent kind refused: %+v %v", d, err)
	}
	other := res("dev")
	other.EnvironmentID = "44444444-4444-4444-8444-444444444444"
	if d, err := a.Decide(ctxFor([]string{"viewer"}, "dev", ""), "agent.read", other); err != nil || d.Allow {
		t.Fatalf("unknown target environment must be a plain deny: %+v %v", d, err)
	}
	fail = true
	if d, err := a.Decide(ctxFor([]string{"viewer"}, "dev", ""), "agent.read", res("dev")); err == nil || d.Allow {
		t.Fatalf("lookup failure must deny: %+v %v", d, err)
	}
	// Halts never wait on the lookup (M4 D1).
	if d, err := a.Decide(ctxFor([]string{"platform_operator", "operator"}, "prod", "mfa"), "killswitch.halt_global", res("prod")); err != nil || !d.Allow {
		t.Fatalf("halt blocked by the kind lookup: %+v %v", d, err)
	}
}
