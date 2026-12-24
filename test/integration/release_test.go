//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"

	"go.temporal.io/sdk/testsuite"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/registry/prompts"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
	"github.com/NagaRameshKB/surya/internal/release"
	"github.com/NagaRameshKB/surya/internal/release/eval"
	"github.com/NagaRameshKB/surya/internal/tenancy"
)

func envDoc(name, kind, extra string) string {
	return `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"` + name + `","environment_kind":"` + kind + `"` + extra + `}`
}

// TestReleasePipeline: GitHub push webhook + Actions-authenticated bundle -> dev, promote to
// testing, eval + red-team gate, promote to prod with two approvals, a second release, and a
// one-call rollback after which the prompt registry (as used by the LLM gateway) serves the
// first commit's prompt again. Every step goes through surya-agentgw's HTTP API.
func TestReleasePipeline(t *testing.T) {
	s := newReleaseSlice(t)
	admin := func(method, path, body string) (int, map[string]any) {
		return s.call(method, path, s.devID, "dev", "admin", "mfa", body, "tenant_admin")
	}
	ep := `,"mcp_endpoints":["` + s.upURL + `"]`
	ids := map[string]string{"dev": s.devID}
	for _, d := range []struct{ name, doc string }{
		{"dev", envDoc("dev", "dev", ep)},
		{"qa", envDoc("qa", "testing", ep+`,"promote_from":"dev","budget":{"monthly_limit_micro_usd":1000000000}`)},
		{"prod", envDoc("prod", "prod", ep+`,"promote_from":"qa","requires_approval_for_write":true,"gate":{"eval_required":true,"approvals_required":2}`)},
	} {
		code, out := admin("PUT", "/v1/environments/"+d.name, d.doc)
		if code != 200 && code != 201 {
			t.Fatalf("env %s: %d %v", d.name, code, out)
		}
		ids[d.name] = out["id"].(string)
	}
	code, out := admin("POST", "/v1/github/bindings", `{"repository_id":9001,"repository":"acme/agents","branch":"main",
		"workflow":".github/workflows/release.yaml","pack_path":"domain-packs/core-ops-demo",
		"webhook_secret_env":"SURYA_GH_SECRET","deploy_environment":"dev"}`)
	if code != 201 {
		t.Fatalf("bind %d %v", code, out)
	}
	binding := out["id"].(string)
	kinds := map[string]string{"dev": "dev", "qa": "testing", "prod": "prod"}
	as := func(env, sub, acr string, roles ...string) func(method, path, body string) (int, map[string]any) {
		return func(method, path, body string) (int, map[string]any) {
			return s.call(method, path, ids[env], kinds[env], sub, acr, body, roles...)
		}
	}
	ship := func(commit, prompt string) string {
		t.Helper()
		if c := s.webhook(binding, commit); c != 202 {
			t.Fatalf("webhook %d", c)
		}
		code, out := s.do("POST", "/v1/github/bundles/"+s.tid+"/"+binding, string(s.bundleFor(commit, prompt)),
			map[string]string{"Authorization": "Bearer " + s.actionsToken(commit, nil)})
		if code != 201 || out["deployed"] == nil {
			t.Fatalf("bundle %s: %d %v", commit, code, out)
		}
		return out["digest"].(string)
	}
	evaluate := func(digest string) {
		t.Helper()
		code, out := as("qa", "dev1", "", "developer")("POST", "/v1/releases/evaluations", `{"digest":"`+digest+`"}`)
		if code != 202 || len(s.bridge.evals) == 0 {
			t.Fatalf("start eval %d %v", code, out)
		}
		var ts testsuite.WorkflowTestSuite
		env := ts.NewTestWorkflowEnvironment()
		s.register(env)
		env.ExecuteWorkflow(eval.WorkflowName, s.bridge.evals[len(s.bridge.evals)-1])
		var run release.EvalRun
		if err := env.GetWorkflowResult(&run); err != nil || !run.Passed || run.CasesPassed != 2 || run.RedteamCaught != run.RedteamTotal {
			t.Fatalf("eval %+v %v", run, err)
		}
	}
	toProd := func(digest string) {
		t.Helper()
		if c, o := as("qa", "rm", "mfa", "release_manager")("POST", "/v1/releases/promotions", `{"digest":"`+digest+`"}`); c != 200 || o["status"] != "executed" {
			t.Fatalf("promote qa %d %v", c, o)
		}
		if c, o := as("prod", "rm", "mfa", "release_manager")("POST", "/v1/releases/promotions", `{"digest":"`+digest+`"}`); c != 409 {
			t.Fatalf("prod before eval: %d %v", c, o)
		}
		evaluate(digest)
		c, o := as("prod", "rm", "mfa", "release_manager")("POST", "/v1/releases/promotions", `{"digest":"`+digest+`"}`)
		if c != 200 || o["status"] != "pending" {
			t.Fatalf("promote prod %d %v", c, o)
		}
		id := o["id"].(string)
		for _, a := range []struct {
			sub, acr string
			want     int
			status   string
		}{{"rm", "mfa", 403, ""}, {"ann", "pwd", 403, ""}, {"ann", "mfa", 200, "pending"}, {"bob", "mfa", 200, "pending"}} {
			c, o := as("prod", a.sub, a.acr, "release_approver")("POST", "/v1/releases/promotions/"+id+"/approve", "")
			if c != a.want || (a.status != "" && o["status"] != a.status) {
				t.Fatalf("approve as %s/%s: %d %v", a.sub, a.acr, c, o)
			}
		}
		// Both releases bring a prompt nobody in prod reviewed: they wait for security.
		sec := as("prod", "sec", "mfa", "security_reviewer")
		if c, o := sec("GET", "/v1/releases/promotions/"+id+"/review", ""); c != 200 || len(o["agents"].([]any)) != 1 || o["evaluation"] == nil {
			t.Fatalf("review page %d %v", c, o)
		}
		if c, o := sec("POST", "/v1/releases/promotions/"+id+"/review", ""); c != 200 || o["status"] != "executed" {
			t.Fatalf("security review %d %v", c, o)
		}
	}
	v1 := "You are triage. Answer only from metrics. v1"
	d1 := ship(strings.Repeat("a1", 20), v1)
	toProd(d1)
	d2 := ship(strings.Repeat("b2", 20), "You are triage. v2")
	toProd(d2)
	reg := &prompts.Registry{DB: s.db.App, Keys: s.keys}
	prodCtx := tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "surya://llmgw", Subject: "triage",
		TenantID: s.tid, EnvironmentID: ids["prod"], EnvKind: "prod", Roles: []string{"agent_runtime"},
	})
	if p, err := reg.Load(prodCtx, "triage"); err != nil || p.Text != "You are triage. v2" {
		t.Fatalf("prod prompt before rollback %+v %v", p, err)
	}
	if c, o := as("prod", "rm", "mfa", "release_manager")("POST", "/v1/releases/rollback", `{"digest":"`+d1+`"}`); c != 200 || o["action"] != "rollback" {
		t.Fatalf("rollback %d %v", c, o)
	}
	p, err := reg.Load(prodCtx, "triage")
	if err != nil || p.Text != v1 || p.SHA256 != signing.Digest([]byte(v1)) || p.CommitSHA != strings.Repeat("a1", 20) {
		t.Fatalf("prod prompt after rollback %+v %v", p, err)
	}
	if c, o := as("qa", "v", "", "viewer")("GET", "/v1/releases", ""); c != 200 || len(o["releases"].([]any)) != 2 {
		t.Fatalf("qa history %d %v", c, o)
	}
	if c, o := as("prod", "v", "", "viewer")("GET", "/v1/releases", ""); c != 200 || len(o["releases"].([]any)) != 3 {
		t.Fatalf("prod history %d %v", c, o)
	}
	if c, _ := as("qa", "rm", "mfa", "release_manager")("POST", "/v1/releases/rollback", `{"digest":"`+d1+`"}`); c != 200 {
		t.Fatalf("qa rollback %d", c)
	}
	if c, _ := as("qa", "rm", "mfa", "release_manager")("GET", "/v1/releases/evaluations", ""); c != 200 {
		t.Fatalf("list evals %d", c)
	}
	head, n, err := audit.VerifyDB(context.Background(), s.db.Auditor, s.tid, nil)
	if err != nil || n < 30 {
		t.Fatalf("audit chain %v %d %v", head, n, err)
	}
	var kinds2 []string
	rows, _ := s.db.Admin.Query(context.Background(), `SELECT DISTINCT event_type FROM surya.audit_records
		WHERE event_type LIKE 'release.%' OR event_type LIKE 'github.%' OR event_type LIKE 'environment.%' ORDER BY 1`)
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		kinds2 = append(kinds2, k)
	}
	rows.Close()
	want := "environment.created,environment.updated,github.bound,github.push,release.approved,release.bundle_accepted," +
		"release.deploy,release.evaluated,release.promote,release.promotion_requested,release.reviewed,release.rollback"
	if strings.Join(kinds2, ",") != want {
		t.Fatalf("audit kinds\n got %s\nwant %s", strings.Join(kinds2, ","), want)
	}
}
