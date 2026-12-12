//go:build dast

package dast

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/agentgw"
	"github.com/NagaRameshKB/surya/internal/authn"
	"github.com/NagaRameshKB/surya/internal/killswitch/kstest"
	"github.com/NagaRameshKB/surya/internal/orchestrator"
	"github.com/NagaRameshKB/surya/internal/release/bundle"
	"github.com/NagaRameshKB/surya/internal/release/github"
	"github.com/NagaRameshKB/surya/internal/testoidc"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

const (
	relRepoID = 4242
	relRepo   = "acme/agents"
	relSecret = "dast-webhook-secret-0123456789abcdef0123"
	relAud    = "surya-release"
	relPack   = "domain-packs/core-ops-demo"
	relWF     = ".github/workflows/release.yaml"
)

// relTarget is surya-agentgw with the M5 release pipeline mounted: acme has dev -> qa -> prod
// (two approvals) and a GitHub binding; globex is a second tenant probing acme.
type relTarget struct {
	*target
	envs    map[string]string // "acme/dev" -> env id
	kinds   map[string]string
	binding string
	seq     int
	db      *testpg.DB
}

func startRelease(t *testing.T) *relTarget {
	t.Helper()
	ctx := context.Background()
	db := testpg.New(t)
	rt := &relTarget{
		target: &target{t: t, tenants: map[string][2]string{}}, envs: map[string]string{},
		kinds: map[string]string{"dev": "dev", "qa": "testing", "prod": "prod"}, db: db,
	}
	for _, name := range []string{"acme", "globex"} {
		tid, envs := db.Seed(t, name, map[string]string{"dev": "dev"})
		rt.tenants[name] = [2]string{tid, envs["dev"]}
		rt.envs[name+"/dev"] = envs["dev"]
	}
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	raw, err := os.ReadFile("../../deploy/agentgw/agentgw.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := agentgw.Parse([]byte(strings.Replace(string(raw), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		base64.StdEncoding.EncodeToString(pub), 1)))
	if err != nil {
		t.Fatal(err)
	}
	rig := kstest.Start(t, nil)
	cfg.Killswitch.PublicKeys, cfg.Killswitch.SigningKeyID = rig.Cfg.Killswitch.PublicKeys, kstest.KeyID
	cfg.Killswitch.Replicas = 1
	cfg.Sandbox, cfg.A2A = nil, nil
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	getenv := func(k string) string {
		switch k {
		case cfg.Killswitch.SigningKeyEnv:
			return rig.Seed
		case "SURYA_RELEASE_KEY":
			return base64.StdEncoding.EncodeToString(seed)
		case "SURYA_GH_SECRET":
			return relSecret
		}
		return zero
	}
	rt.is = testoidc.New(t)
	v, err := authn.New(ctx, authn.Config{IssuerURL: rt.is.URL, Audience: agentAud})
	if err != nil {
		t.Fatal(err)
	}
	actions, err := github.NewVerifier(ctx, rt.is.URL, relAud) // the test IdP plays GitHub Actions
	if err != nil {
		t.Fatal(err)
	}
	b, err := agentgw.Build(ctx, cfg, agentgw.Deps{
		DB: db.App, Authn: v.Middleware, Plane: rig.Plane, Getenv: getenv, Actions: actions,
		Runs: &orchestrator.Runs{C: noTemporal{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(b.Handler)
	t.Cleanup(srv.Close)
	rt.url = srv.URL
	rt.setup()
	return rt
}

func (rt *relTarget) setup() {
	t := rt.t
	ep := `,"mcp_endpoints":["https://mcp.demo-ops.internal"]`
	for _, d := range []struct{ name, extra string }{
		{"dev", ep},
		{"qa", ep + `,"promote_from":"dev"`},
		{"prod", ep + `,"promote_from":"qa","requires_approval_for_write":true,"gate":{"eval_required":true,"approvals_required":2}`},
	} {
		doc := `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"` + d.name +
			`","environment_kind":"` + rt.kinds[d.name] + `"` + d.extra + `}`
		r := rt.as("acme", "dev", "admin", "mfa", "tenant_admin")("PUT", "/v1/environments/"+d.name, doc)
		if r.status != 200 && r.status != 201 {
			t.Fatalf("env %s: %d %s", d.name, r.status, r.body)
		}
		rt.envs["acme/"+d.name] = field(r, "id")
	}
	r := rt.as("acme", "dev", "admin", "mfa", "tenant_admin")("POST", "/v1/github/bindings",
		fmt.Sprintf(`{"repository_id":%d,"repository":%q,"branch":"main","workflow":%q,"pack_path":%q,
		"webhook_secret_env":"SURYA_GH_SECRET","deploy_environment":"dev"}`, relRepoID, relRepo, relWF, relPack))
	if r.status != 201 {
		t.Fatalf("bind %d %s", r.status, r.body)
	}
	rt.binding = field(r, "id")
}

func field(r reply, k string) string {
	var m map[string]any
	_ = json.Unmarshal([]byte(r.body), &m)
	s, _ := m[k].(string)
	return s
}

// as returns a caller for tenant's env as sub with acr and roles.
func (rt *relTarget) as(tenant, env, sub, acr string, roles ...string) func(method, path, body string) reply {
	return func(method, path, body string) reply {
		ids := rt.tenants[tenant]
		tok := rt.is.Token(rt.t, agentAud, map[string]any{
			"sub": sub, "surya_tenant": ids[0], "surya_env": rt.envs[tenant+"/"+env],
			"surya_env_kind": rt.kinds[env], "surya_roles": roles, "acr": acr,
		})
		return rt.send(method, path, "Bearer "+tok, "application/json", body, nil)
	}
}

// pushBody is a push event for commit on main of the bound repository.
func pushBody(commit string) string {
	return fmt.Sprintf(`{"ref":"refs/heads/main","after":%q,"repository":{"id":%d,"full_name":%q}}`, commit, relRepoID, relRepo)
}

// hook sends a webhook to tenant's binding with the given secret and delivery id ("" = next).
func (rt *relTarget) hook(tenant, binding, secret, delivery, body string) reply {
	if delivery == "" {
		rt.seq++
		delivery = fmt.Sprintf("00000000-0000-4000-8000-%012d", rt.seq)
	}
	h := map[string]string{"X-GitHub-Event": "push", "X-GitHub-Delivery": delivery}
	if secret != "" {
		h["X-Hub-Signature-256"] = github.Sign([]byte(secret), []byte(body))
	}
	return rt.send("POST", "/v1/github/webhooks/"+rt.tenants[tenant][0]+"/"+binding, "", "application/json", body, h)
}

// bundle encodes the reference pack at commit with the given prompt.
func (rt *relTarget) bundle(commit, prompt string) []byte {
	files, err := bundle.FromRepo(os.DirFS("../.."), relPack)
	if err != nil {
		rt.t.Fatal(err)
	}
	files["prompts/triage.md"] = []byte(prompt)
	b, err := bundle.New(relRepoID, relRepo, commit, relPack, files)
	if err != nil {
		rt.t.Fatal(err)
	}
	raw, err := b.Encode()
	if err != nil {
		rt.t.Fatal(err)
	}
	return raw
}

// actionsClaims are what GitHub Actions would mint for the release job at commit.
func actionsClaims(commit string) map[string]any {
	return map[string]any{
		"sub": "repo:" + relRepo + ":ref:refs/heads/main", "repository": relRepo, "repository_id": fmt.Sprint(relRepoID),
		"ref": "refs/heads/main", "ref_type": "branch", "ref_protected": "true", "sha": commit, "event_name": "push",
		"job_workflow_ref": relRepo + "/" + relWF + "@refs/heads/main", "run_id": "77",
	}
}

func (rt *relTarget) upload(tenant, binding, auth string, raw []byte) reply {
	return rt.send("POST", "/v1/github/bundles/"+rt.tenants[tenant][0]+"/"+binding, auth, "application/json", string(raw), nil)
}

// evalResult records an eval run of digest in acme's qa as the eval worker would (the eval
// workflow itself is exercised end to end in test/integration).
func (rt *relTarget) evalResult(digest string, passed bool) {
	caught := 8
	if !passed {
		caught = 7
	}
	if _, err := rt.db.Admin.Exec(context.Background(), `INSERT INTO surya.eval_runs (tenant_id, environment_id, id,
		digest, passed, cases_passed, cases_total, redteam_caught, redteam_total, benign_flagged, results, requested_by)
		VALUES ($1, $2, gen_random_uuid(), $3, $4, 2, 2, $5, 8, 0, '[]', 'dast')`,
		rt.tenants["acme"][0], rt.envs["acme/qa"], digest, passed, caught); err != nil {
		rt.t.Fatal(err)
	}
}
