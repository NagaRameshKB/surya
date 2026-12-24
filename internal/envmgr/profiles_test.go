package envmgr_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/envmgr"
)

func TestProfilesLookupScopedCachedAndEnforced(t *testing.T) {
	m, db, tid, envs := setup(t)
	bg := context.Background()
	if _, err := db.Admin.Exec(bg, `UPDATE surya.environments SET policy_profile = 'strict', secret_backend = 'vault-dev',
		per_run_budget_micro_usd = 250000 WHERE id = $1`, envs["dev"]); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_000_000, 0)
	p := &envmgr.Profiles{DB: db.App, Now: func() time.Time { return now }}
	ctx := ctxFor(tid, envs["dev"], "dev", "", "viewer")
	s, err := p.Settings(ctx, tid, envs["dev"])
	if err != nil || !reflect.DeepEqual(s, envmgr.Settings{
		Name: "dev", Kind: "dev", Profile: "strict", SecretBackend: "vault-dev", PerRunBudget: 250000, Registration: "report", Endpoints: []string{},
	}) {
		t.Fatalf("settings %+v %v", s, err)
	}
	if _, err := db.Admin.Exec(bg, `UPDATE surya.environments SET policy_profile = 'default' WHERE id = $1`, envs["dev"]); err != nil {
		t.Fatal(err)
	}
	if prof, _ := p.Profile(ctx, tid, envs["dev"]); prof != "strict" {
		t.Fatalf("cached value expected within the TTL, got %s", prof)
	}
	now = now.Add(envmgr.ProfileTTL + time.Second)
	if prof, _ := p.Profile(ctx, tid, envs["dev"]); prof != "default" {
		t.Fatalf("change not applied after the TTL: %s", prof)
	}
	gid, genvs := db.Seed(t, "globex", map[string]string{"dev": "dev"})
	if _, err := p.Profile(ctx, gid, genvs["dev"]); !errors.Is(err, envmgr.ErrNotFound) {
		t.Fatalf("other tenant's environment: %v", err)
	}
	if _, err := p.Profile(ctx, tid, genvs["dev"]); !errors.Is(err, envmgr.ErrNotFound) {
		t.Fatalf("other tenant's environment id under our tenant: %v", err)
	}
	if _, err := p.Profile(bg, tid, envs["dev"]); err == nil {
		t.Fatal("lookup without a principal")
	}
	if k, err := p.Kind(ctx, tid, envs["dev"]); err != nil || k != "dev" {
		t.Fatalf("stored kind: %q %v", k, err)
	}
	if _, err := p.Kind(ctx, tid, genvs["dev"]); !errors.Is(err, authz.ErrUnknownEnvironment) {
		t.Fatalf("kind of another tenant's environment: %v", err)
	}
	// Wired into authz: the manager's own actions now follow the strict profile.
	_, _ = db.Admin.Exec(bg, `UPDATE surya.environments SET policy_profile = 'strict' WHERE id = $1`, envs["dev"])
	now = now.Add(time.Hour)
	az, err := authz.New(bg)
	if err != nil {
		t.Fatal(err)
	}
	az.Profiles = p.Profile
	strict := &envmgr.Manager{DB: m.DB, Authz: az}
	if _, _, err := strict.Apply(ctxFor(tid, envs["dev"], "dev", "pwd", "tenant_admin"), []byte(testingDoc)); !errors.Is(err, envmgr.ErrForbidden) {
		t.Fatalf("strict profile without MFA: %v", err)
	}
	if _, _, err := strict.Apply(ctxFor(tid, envs["dev"], "dev", "mfa", "tenant_admin"), []byte(testingDoc)); err != nil {
		t.Fatalf("strict profile with MFA: %v", err)
	}
}
