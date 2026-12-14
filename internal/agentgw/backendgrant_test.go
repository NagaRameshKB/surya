package agentgw

import (
	"context"
	"errors"
	"testing"

	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/secrets"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

type fakeBackend struct{ issued int }

func (f *fakeBackend) Issue(context.Context, secrets.Grant) (secrets.Credential, error) {
	f.issued++
	return secrets.Credential{Kind: "bearer", Secret: "tok"}, nil
}
func (f *fakeBackend) Revoke(context.Context, secrets.Grant) error { return nil }

func principal(tenant, env string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp.test", Subject: "agent", TenantID: tenant, EnvironmentID: env,
		EnvKind: "dev", Roles: []string{"agent_runtime"},
	})
}

// TestSecretBackendNeverCrossesTenants (GHSA-f9vc): a tenant that points its environment at
// a backend the platform granted to another tenant gets no lease from it.
func TestSecretBackendNeverCrossesTenants(t *testing.T) {
	db := testpg.New(t)
	acme, acmeEnvs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	globex, globexEnvs := db.Seed(t, "globex", map[string]string{"dev": "dev"})
	var cfg Config
	cfg.SecretBackends = append(cfg.SecretBackends, struct {
		Name             string            `json:"name"`
		Kind             string            `json:"kind"`
		TokenEndpoint    string            `json:"token_endpoint"`
		RevokeEndpoint   string            `json:"revoke_endpoint"`
		ClientID         string            `json:"client_id"`
		SubjectTokenFile string            `json:"subject_token_file"`
		Audiences        map[string]string `json:"audiences"`
		Allow            []BackendGrant    `json:"allow"`
	}{Name: "globex-prod", Kind: "token_exchange", Allow: []BackendGrant{{Tenant: globex, Environments: []string{"dev"}}}})
	broker := secrets.NewBroker(db.App)
	bindSecrets(cfg, broker, &envmgr.Profiles{DB: db.App}, nil)
	fake := &fakeBackend{}
	broker.RegisterShared("globex-prod", fake) // stand in for the token exchange
	for _, env := range []string{acmeEnvs["dev"], globexEnvs["dev"]} {
		if _, err := db.Admin.Exec(context.Background(),
			`UPDATE surya.environments SET secret_backend = 'globex-prod' WHERE id = $1`, env); err != nil {
			t.Fatal(err)
		}
	}
	req := secrets.Request{Backend: secrets.EnvironmentBackend, TaskID: "t1", Tool: "mcp/x", Target: "https://mcp.x/mcp"}
	if _, err := broker.Issue(principal(acme, acmeEnvs["dev"]), req); !errors.Is(err, secrets.ErrNoBackend) {
		t.Fatalf("acme leased from globex's backend: %v", err)
	}
	if fake.issued != 0 {
		t.Fatal("the backend was called for a tenant it is not granted to")
	}
	if _, err := broker.Issue(principal(globex, globexEnvs["dev"]), req); err != nil || fake.issued != 1 {
		t.Fatalf("granted tenant refused: %v", err)
	}
}

func TestBackendGrantCheck(t *testing.T) {
	const a, b = "00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b"
	g := backendGrants{
		"shared": {{Tenant: a, Environments: []string{"*"}}, {Tenant: b, Environments: []string{"dev"}}},
	}
	for _, ok := range [][3]string{{a, "prod", "shared"}, {b, "dev", "shared"}, {b, "x", "unconfigured"}} {
		if err := g.check(ok[0], ok[1], ok[2]); err != nil {
			t.Errorf("%v refused: %v", ok, err)
		}
	}
	for _, bad := range [][3]string{{b, "prod", "shared"}, {"00000000-0000-4000-8000-00000000000c", "dev", "shared"}} {
		if err := g.check(bad[0], bad[1], bad[2]); !errors.Is(err, errBackendNotGranted) {
			t.Errorf("%v allowed: %v", bad, err)
		}
	}
}
