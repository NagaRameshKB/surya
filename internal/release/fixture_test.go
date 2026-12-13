package release_test

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/registry/tools"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/release/github"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const (
	repoID   = 4242
	repo     = "acme/agents"
	secret   = "0123456789abcdef0123456789abcdef-webhook"
	keyID    = "release-1"
	endpoint = "https://mcp.demo-ops.internal"
)

// fakeActions accepts "tok:<sha>" (a token GitHub would issue for that commit) and "tok:<sha>:<edit>"
// for tokens whose claims differ in one field.
type fakeActions struct{}

func (fakeActions) Verify(_ context.Context, raw string) (github.Claims, error) {
	parts := strings.Split(raw, ":")
	if len(parts) < 2 || parts[0] != "tok" {
		return github.Claims{}, github.ErrToken
	}
	c := github.Claims{
		Repository: repo, RepositoryID: strconv.Itoa(repoID), Ref: "refs/heads/main", RefType: "branch",
		RefProtected: "true", SHA: parts[1], EventName: "push", RunID: "77",
		JobWorkflowRef: repo + "/.github/workflows/release.yaml@refs/heads/main",
	}
	if len(parts) == 3 {
		switch parts[2] {
		case "unprotected":
			c.RefProtected = "false"
		case "otherwf":
			c.JobWorkflowRef = repo + "/.github/workflows/other.yaml@refs/heads/main"
		case "pr":
			c.EventName = "pull_request"
		}
	}
	return c, nil
}

type fixture struct {
	svc  *release.Service
	db   *testpg.DB
	tid  string
	envs map[string]string
	b    release.Binding
	env  map[string]string
}

func sha(n int) string { return strings.Repeat(string("abcdef0123456789"[n%16]), 40) }

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db := testpg.New(t)
	ctx := context.Background()
	az, err := authz.New(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key, err := signing.GenerateKey(signing.HybridMLDSA65) // bundles, manifests and prompts: hybrid (issue 10)
	if err != nil {
		t.Fatal(err)
	}
	ring := signing.Keyring{keyID: key.Public()}
	f := &fixture{db: db, env: map[string]string{"SURYA_GH_SECRET": secret, "SURYA_SHORT": "short"}}
	f.svc = &release.Service{
		DB: db.App, Authz: az, Tools: &tools.Registry{DB: db.App, Keys: ring}, Prompts: &prompts.Registry{DB: db.App, Keys: ring},
		Trusted: ring, KeyID: keyID, Key: key, Actions: fakeActions{}, Getenv: func(k string) string { return f.env[k] },
	}
	if err := f.svc.Check(); err != nil {
		t.Fatal(err)
	}
	f.tid, f.envs = db.Seed(t, "acme", map[string]string{"dev": "dev"})
	m := &envmgr.Manager{DB: db.App, Authz: az}
	admin := f.as("dev", "admin", "mfa", "tenant_admin")
	for _, doc := range []string{
		`{"apiVersion":"surya.dev/v1","kind":"Environment","name":"dev","environment_kind":"dev","mcp_endpoints":["` + endpoint + `"]}`,
		`{"apiVersion":"surya.dev/v1","kind":"Environment","name":"qa","environment_kind":"testing","promote_from":"dev",
		  "mcp_endpoints":["` + endpoint + `"],"gate":{"eval_required":false,"approvals_required":0}}`,
		`{"apiVersion":"surya.dev/v1","kind":"Environment","name":"prod","environment_kind":"prod","promote_from":"qa",
		  "requires_approval_for_write":true,"mcp_endpoints":["` + endpoint + `/mcp"],"gate":{"eval_required":true,"approvals_required":2}}`,
	} {
		e, _, err := m.Apply(admin, []byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		f.envs[e.Name] = e.ID
	}
	f.b, err = f.svc.Bind(admin, release.Binding{
		RepositoryID: repoID, Repository: repo, Branch: "main", Workflow: ".github/workflows/release.yaml",
		PackPath: "domain-packs/core-ops-demo", WebhookSecretEnv: "SURYA_GH_SECRET", DeployEnv: "dev",
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

var kinds = map[string]string{"dev": "dev", "qa": "testing", "prod": "prod"}

// as returns a principal context in the named environment.
func (f *fixture) as(env, subject, acr string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp.test", Subject: subject, TenantID: f.tid, EnvironmentID: f.envs[env],
		EnvKind: kinds[env], Roles: roles, ACR: acr,
	})
}

// files returns the reference pack (with CODEOWNERS); prompt, when set, replaces the prompt.
func files(t *testing.T, prompt string) map[string][]byte {
	t.Helper()
	fs, err := bundle.FromRepo(os.DirFS("../.."), "domain-packs/core-ops-demo")
	if err != nil {
		t.Fatal(err)
	}
	if prompt != "" {
		fs["prompts/triage.md"] = []byte(prompt)
	}
	return fs
}

func encode(t *testing.T, commit string, fs map[string][]byte) []byte {
	t.Helper()
	b, err := bundle.New(repoID, repo, commit, "domain-packs/core-ops-demo", fs)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var deliveries int

func (f *fixture) push(t *testing.T, commit string) {
	t.Helper()
	body := []byte(`{"ref":"refs/heads/main","after":"` + commit + `","repository":{"id":` + strconv.Itoa(repoID) + `,"full_name":"` + repo + `"}}`)
	deliveries++
	id := "00000000-0000-4000-8000-" + strings.Repeat("0", 12-len(strconv.Itoa(deliveries))) + strconv.Itoa(deliveries)
	if _, err := f.svc.Webhook(context.Background(), release.Delivery{
		Tenant: f.tid, Binding: f.b.ID, Event: "push", ID: id, Signature: github.Sign([]byte(secret), body), Body: body,
	}); err != nil {
		t.Fatalf("push %s: %v", commit, err)
	}
}

// ship pushes and uploads commit with the given prompt; it returns the accepted digest.
func (f *fixture) ship(t *testing.T, n int, prompt string) string {
	t.Helper()
	f.push(t, sha(n))
	acc, err := f.svc.Submit(context.Background(), f.tid, f.b.ID, "tok:"+sha(n), encode(t, sha(n), files(t, prompt)))
	if err != nil || acc.Deployed == nil {
		t.Fatalf("submit %d: %+v %v", n, acc, err)
	}
	return acc.Digest
}

func (f *fixture) prompt(t *testing.T, env string) string {
	t.Helper()
	p, err := f.svc.Prompts.Load(f.as(env, "runner", "", "viewer"), "triage")
	if err != nil {
		t.Fatalf("load prompt in %s: %v", env, err)
	}
	return p.Text
}

func is(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}
