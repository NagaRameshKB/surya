package authz

import (
	"context"
	"errors"
	"testing"
)

func TestProfilesAreEnforcedAndFailClosed(t *testing.T) {
	a := newAuthz(t)
	profiles := map[string]string{envA: "strict"}
	var looked []string
	fail := false
	a.Profiles = func(_ context.Context, tenant, env string) (string, error) {
		looked = append(looked, tenant+"/"+env)
		if fail {
			return "", errors.New("database down")
		}
		if p, ok := profiles[env]; ok {
			return p, nil
		}
		return "", ErrUnknownEnvironment
	}
	dev := ctxFor([]string{"developer"}, "dev", "pwd")
	if _, err := a.Authorize(dev, "agent.deploy", res("dev")); err == nil {
		t.Fatal("strict profile let a change through without MFA")
	}
	if d, err := a.Authorize(ctxFor([]string{"developer"}, "dev", "mfa"), "agent.deploy", res("dev")); err != nil || !d.Allow {
		t.Fatalf("strict + MFA: %+v %v", d, err)
	}
	d, err := a.Decide(ctxFor([]string{"agent_runtime"}, "dev", ""), "tool.call.write", res("dev"))
	if err != nil || !d.Allow || !d.RequiresHITL {
		t.Fatalf("strict write tool must pause for a human: %+v %v", d, err)
	}
	if looked[0] != tenantA+"/"+envA {
		t.Fatalf("lookup %v", looked)
	}
	profiles[envA] = "lenient"
	if _, err := a.Authorize(ctxFor([]string{"viewer"}, "dev", "mfa"), "agent.read", res("dev")); err == nil {
		t.Fatal("unknown profile allowed a read")
	}
	none := res("dev")
	none.EnvironmentID = "" // tenant-level actions on a new environment use the caller's
	profiles[envA] = "default"
	if _, err := a.Authorize(ctxFor([]string{"tenant_admin"}, "dev", "mfa"), "environment.manage", none); err != nil {
		t.Fatalf("caller env fallback: %v", err)
	}
	other := res("dev")
	other.EnvironmentID = "44444444-4444-4444-8444-444444444444"
	if d, err := a.Decide(ctxFor([]string{"viewer"}, "dev", "mfa"), "agent.read", other); err != nil || d.Allow {
		t.Fatalf("unknown environment must be a plain deny: %+v %v", d, err)
	}
	fail = true
	if d, err := a.Decide(ctxFor([]string{"viewer"}, "dev", "mfa"), "agent.read", res("dev")); err == nil || d.Allow {
		t.Fatalf("lookup failure must deny: %+v %v", d, err)
	}
	n := len(looked)
	op := ctxFor([]string{"platform_operator", "operator"}, "prod", "mfa")
	for _, action := range []string{"killswitch.halt_global", "run.halt"} {
		if d, err := a.Decide(op, action, res("prod")); err != nil || !d.Allow {
			t.Fatalf("%s must not depend on the profile lookup: %+v %v", action, d, err)
		}
	}
	if len(looked) != n {
		t.Fatal("emergency actions consulted the database")
	}
}
