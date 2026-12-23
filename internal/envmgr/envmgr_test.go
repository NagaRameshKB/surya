package envmgr_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/envmgr"
	"github.com/NagaRameshKB/surya/internal/llmgw/budget"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

func ctxFor(tenant, env, kind, acr string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp.test", Subject: "admin", TenantID: tenant, EnvironmentID: env,
		EnvKind: kind, Roles: roles, ACR: acr,
	})
}

func setup(t *testing.T) (*envmgr.Manager, *testpg.DB, string, map[string]string) {
	t.Helper()
	db := testpg.New(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev"})
	return &envmgr.Manager{DB: db.App, Authz: az}, db, tid, envs
}

const testingDoc = `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"qa","environment_kind":"testing",
  "promote_from":"dev","mcp_endpoints":["https://mcp.demo-ops.internal"],
  "budget":{"monthly_limit_micro_usd":5000000,"per_run_limit_micro_usd":100000},
  "gate":{"eval_required":false,"approvals_required":0,"redteam_min_detection":0.9}}`

const prodDoc = `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"prod","environment_kind":"prod",
  "promote_from":"qa","requires_approval_for_write":true,"gate":{"eval_required":true,"approvals_required":2}}`

func TestApplyCreatesUpdatesAndSetsBudget(t *testing.T) {
	m, db, tid, envs := setup(t)
	admin := ctxFor(tid, envs["dev"], "dev", "mfa", "tenant_admin")
	qa, created, err := m.Apply(admin, []byte(testingDoc))
	if err != nil || !created || qa.PromoteFromID != envs["dev"] || qa.RedteamMinDetection != 0.9 {
		t.Fatalf("create: %+v %v %v", qa, created, err)
	}
	h, err := (&budget.Ledger{DB: db.App}).Headroom(ctxFor(tid, qa.ID, "testing", "", "viewer"), budget.Agent{})
	if err != nil || h != 5000000 {
		t.Fatalf("budget headroom %d %v", h, err)
	}
	if _, _, err := m.Apply(admin, []byte(prodDoc)); err != nil {
		t.Fatalf("prod: %v", err)
	}
	upd := strings.Replace(testingDoc, `"approvals_required":0`, `"approvals_required":1`, 1)
	qa2, created, err := m.Apply(admin, []byte(upd))
	if err != nil || created || qa2.ID != qa.ID || qa2.ApprovalsRequired != 1 {
		t.Fatalf("update: %+v %v %v", qa2, created, err)
	}
	list, err := m.List(ctxFor(tid, envs["dev"], "dev", "", "viewer"))
	if err != nil || len(list) != 3 || list[2].Name != "qa" || !list[2].Allows("https://mcp.demo-ops.internal/mcp") {
		t.Fatalf("list: %+v %v", list, err)
	}
	var n int
	if err := db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records
		WHERE event_type LIKE 'environment.%' AND environment_id IS NULL`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("audit records %d %v", n, err)
	}
}

func TestApplyRefusals(t *testing.T) {
	m, _, tid, envs := setup(t)
	admin := ctxFor(tid, envs["dev"], "dev", "mfa", "tenant_admin")
	if _, _, err := m.Apply(admin, []byte(testingDoc)); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"kind change":    strings.Replace(testingDoc, `"environment_kind":"testing"`, `"environment_kind":"custom"`, 1),
		"self edge":      strings.Replace(testingDoc, `"promote_from":"dev"`, `"promote_from":"qa"`, 1),
		"missing source": strings.Replace(testingDoc, `"promote_from":"dev"`, `"promote_from":"nope"`, 1),
		"http endpoint":  strings.Replace(testingDoc, `https://mcp`, `http://mcp`, 1),
		"cred endpoint":  strings.Replace(testingDoc, `https://mcp`, `https://u:p@mcp`, 1),
		"bad profile":    strings.Replace(testingDoc, `"promote_from"`, `"policy_profile":"Bad_Name","promote_from"`, 1),
		"cycle":          `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"dev","environment_kind":"dev","promote_from":"qa"}`,
		"prod ungated":   `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"p","environment_kind":"prod","promote_from":"qa"}`,
		"not json":       `{`,
		"eval from dev":  strings.Replace(testingDoc, `"eval_required":false`, `"eval_required":true`, 1),
		"eval no source": `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"z","environment_kind":"custom","gate":{"eval_required":true}}`,
	}
	for name, doc := range cases {
		if _, _, err := m.Apply(admin, []byte(doc)); !errors.Is(err, envmgr.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := m.Apply(ctxFor(tid, envs["dev"], "dev", "pwd", "tenant_admin"), []byte(prodDoc)); !errors.Is(err, envmgr.ErrForbidden) {
		t.Errorf("prod without MFA: %v", err)
	}
	if _, _, err := m.Apply(ctxFor(tid, envs["dev"], "dev", "mfa", "developer"), []byte(testingDoc)); !errors.Is(err, envmgr.ErrForbidden) {
		t.Errorf("developer: %v", err)
	}
	if _, err := m.List(context.Background()); err == nil {
		t.Error("list without principal")
	}
	out := strings.Replace(testingDoc, `"name":"qa"`, `"name":"stage"`, 1)
	out = strings.Replace(out, `"environment_kind":"testing"`, `"environment_kind":"custom"`, 1)
	if _, _, err := m.Apply(admin, []byte(strings.Replace(out, `"promote_from":"dev"`, `"promote_from":"qa"`, 1))); err != nil {
		t.Fatalf("chain: %v", err)
	}
	for i := 0; i < envmgr.MaxEnvironments-3; i++ {
		doc := `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"e` + string(rune('a'+i)) + `","environment_kind":"dev"}`
		if _, _, err := m.Apply(admin, []byte(doc)); err != nil {
			t.Fatalf("env %d: %v", i, err)
		}
	}
	over := `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"over","environment_kind":"dev"}`
	if _, _, err := m.Apply(admin, []byte(over)); !errors.Is(err, envmgr.ErrInvalid) {
		t.Fatalf("over the limit: %v", err)
	}
}

func TestProdNeverFeedsNonProd(t *testing.T) {
	m, _, tid, envs := setup(t)
	admin := ctxFor(tid, envs["dev"], "dev", "mfa", "tenant_admin")
	for _, d := range []string{testingDoc, prodDoc} {
		if _, _, err := m.Apply(admin, []byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	doc := `{"apiVersion":"surya.dev/v1","kind":"Environment","name":"x","environment_kind":"custom","promote_from":"prod"}`
	if _, _, err := m.Apply(admin, []byte(doc)); !errors.Is(err, envmgr.ErrInvalid) {
		t.Fatalf("out of prod: %v", err)
	}
}

func TestHTTP(t *testing.T) {
	m, _, tid, envs := setup(t)
	mux := http.NewServeMux()
	as := func(ctx context.Context) func(http.Handler) http.Handler {
		return func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(ctx)) })
		}
	}
	admin := ctxFor(tid, envs["dev"], "dev", "mfa", "tenant_admin")
	m.Routes(mux, as(admin))
	do := func(method, path, body string) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec.Code
	}
	if c := do("PUT", "/v1/environments/qa", testingDoc); c != 201 {
		t.Fatalf("create %d", c)
	}
	if c := do("PUT", "/v1/environments/qa", testingDoc); c != 200 {
		t.Fatalf("update %d", c)
	}
	if c := do("PUT", "/v1/environments/other", testingDoc); c != 400 {
		t.Fatalf("name mismatch %d", c)
	}
	if c := do("PUT", "/v1/environments/qa", strings.Replace(testingDoc, "https://", "http://", 1)); c != 400 {
		t.Fatalf("invalid %d", c)
	}
	if c := do("GET", "/v1/environments", ""); c != 200 {
		t.Fatalf("list %d", c)
	}
	mux2 := http.NewServeMux()
	m.Routes(mux2, as(ctxFor(tid, envs["dev"], "dev", "mfa", "viewer")))
	rec := httptest.NewRecorder()
	mux2.ServeHTTP(rec, httptest.NewRequest("PUT", "/v1/environments/qa", strings.NewReader(testingDoc)))
	if rec.Code != 403 {
		t.Fatalf("viewer %d", rec.Code)
	}
	mux3 := http.NewServeMux()
	m.Routes(mux3, as(context.Background()))
	rec = httptest.NewRecorder()
	mux3.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/environments", nil))
	if rec.Code != 403 && rec.Code != 503 {
		t.Fatalf("no principal %d", rec.Code)
	}
}

func TestAllowsIsPathBounded(t *testing.T) {
	e := envmgr.Env{Endpoints: []string{"https://mcp.example.com/ops/"}}
	for srv, want := range map[string]bool{
		"https://mcp.example.com/ops": true, "https://mcp.example.com/ops/mcp": true,
		"https://mcp.example.com/opsx": false, "https://mcp.example.com/ops.evil.net/mcp": false,
		"https://mcp.example.com": false,
	} {
		if got := e.Allows(srv); got != want {
			t.Errorf("%s: %v", srv, got)
		}
	}
	if (envmgr.Env{}).Allows("https://mcp.example.com/ops") {
		t.Error("an empty allowlist allows nothing")
	}
}

// TestApplyRefusesUngrantedSecretBackend: an environment cannot be pointed at a
// secret backend the platform has not granted to its tenant, and nothing is written or audited.
func TestApplyRefusesUngrantedSecretBackend(t *testing.T) {
	m, db, tid, envs := setup(t)
	m.BackendAllowed = func(tenantID, envName, backend string) error {
		if backend == "globex-prod" {
			return errors.New("not granted")
		}
		return nil
	}
	admin := ctxFor(tid, envs["dev"], "dev", "mfa", "tenant_admin")
	hijack := strings.Replace(testingDoc, `"environment_kind":"testing",`, `"environment_kind":"testing","secret_backend":"globex-prod",`, 1)
	if _, _, err := m.Apply(admin, []byte(hijack)); !errors.Is(err, envmgr.ErrInvalid) {
		t.Fatalf("ungranted backend accepted: %v", err)
	}
	var n int
	if err := db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.environments WHERE name = 'qa'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("environment written: %d %v", n, err)
	}
	if _, _, err := m.Apply(admin, []byte(testingDoc)); err != nil {
		t.Fatalf("granted backend refused: %v", err)
	}
}
