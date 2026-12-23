package console_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/audit"
	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/console"
	"github.com/NagaRameshKB/surya/internal/registry/agents"
	"github.com/NagaRameshKB/surya/internal/registry/regtest"
	"github.com/NagaRameshKB/surya/internal/telemetry"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

type env struct {
	db        *testpg.DB
	svc       *console.Service
	key       ed25519.PrivateKey // signs agent records (regtest.KeyID)
	tid, oid  string
	envs, oth map[string]string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := testpg.New(t)
	e := &env{db: db}
	e.tid, e.envs = db.Seed(t, "acme", map[string]string{"dev": "dev", "prod": "prod"})
	e.oid, e.oth = db.Seed(t, "globex", map[string]string{"dev": "dev"})
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	keys, priv := regtest.Keys(t)
	e.key = priv
	e.svc = &console.Service{DB: db.App, Authz: az, Poll: 10 * time.Millisecond, MaxStreams: 1, Registry: &agents.Registry{DB: db.App, Keys: keys}}
	return e
}

func (e *env) as(tid, envID, subject string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: subject, TenantID: tid, EnvironmentID: envID,
		EnvKind: "dev", Roles: roles, ACR: "pwd",
	})
}

// run creates a run with one recorded decision in (tid, envID).
func (e *env) run(t *testing.T, tid, envID, id string, finished bool) {
	t.Helper()
	ctx := context.Background()
	if _, err := e.db.Admin.Exec(ctx, `INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent,
		requested_by, state, plan, finished_at) VALUES ($1, $2, $3, 'triage', 'alice', $4,
		'["demo-ops/read_metrics"]', CASE WHEN $5 THEN now() END)`,
		tid, envID, id, map[bool]string{true: "TASK_STATE_COMPLETED", false: "TASK_STATE_WORKING"}[finished],
		finished); err != nil {
		t.Fatal(err)
	}
	e.trace(t, tid, envID, id, "planned for alice@example.com")
}

func (e *env) trace(t *testing.T, tid, envID, run, summary string) {
	t.Helper()
	rec := &telemetry.Recorder{DB: e.db.App}
	_, err := rec.Record(e.as(tid, envID, "worker", "agent_runtime"), telemetry.Decision{
		RunID: run, Agent: "triage", Kind: telemetry.KindPlan, Summary: summary,
		Options: []string{"a", "b"}, Action: "a", Confidence: 0.5,
		Checks: []telemetry.Check{{Name: "tool_registry", Passed: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func as(ctx context.Context) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(ctx)) })
	}
}

func do(t *testing.T, ctx context.Context, svc *console.Service, method, path, body string) (int, map[string]any) {
	t.Helper()
	mux := http.NewServeMux()
	svc.Routes(mux, as(ctx))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestRunsAreScopedAndRedacted(t *testing.T) {
	e := newEnv(t)
	e.run(t, e.tid, e.envs["dev"], "run-dev", false)
	e.run(t, e.tid, e.envs["prod"], "run-prod", true)
	e.run(t, e.oid, e.oth["dev"], "run-other", true)
	viewer := e.as(e.tid, e.envs["dev"], "vic", "viewer")
	c, out := do(t, viewer, e.svc, "GET", "/v1/runs", "")
	if runs, _ := out["runs"].([]any); c != 200 || len(runs) != 1 || runs[0].(map[string]any)["id"] != "run-dev" {
		t.Fatalf("list %d %v", c, out)
	}
	c, out = do(t, viewer, e.svc, "GET", "/v1/runs/run-dev", "")
	traces, _ := out["traces"].([]any)
	if c != 200 || len(traces) != 1 {
		t.Fatalf("detail %d %v", c, out)
	}
	tr := traces[0].(map[string]any)
	if s := tr["reasoning_summary"].(string); strings.Contains(s, "alice@example.com") || tr["kind"] != "plan" {
		t.Fatalf("trace not redacted or wrong: %v", tr)
	}
	// Other environment, other tenant, malformed and unknown ids are all 404.
	for _, id := range []string{"run-prod", "run-other", "no-such-run", "bad%20id"} {
		if c, _ := do(t, viewer, e.svc, "GET", "/v1/runs/"+id, ""); c != 404 {
			t.Fatalf("%s: %d", id, c)
		}
	}
	if c, out := do(t, viewer, e.svc, "GET", "/v1/runs?state=TASK_STATE_COMPLETED", ""); c != 200 || len(out["runs"].([]any)) != 0 {
		t.Fatalf("filter %d %v", c, out)
	}
	if c, _ := do(t, viewer, e.svc, "GET", "/v1/runs?state=x'or'1", ""); c != 400 {
		t.Fatalf("bad state: %d", c)
	}
	auditor := e.as(e.tid, e.envs["dev"], "aud", "auditor")
	for _, p := range []string{"/v1/runs", "/v1/runs/run-dev", "/v1/runs/run-dev/events", "/v1/metrics/summary"} {
		if c, _ := do(t, auditor, e.svc, "GET", p, ""); c != 403 {
			t.Fatalf("auditor %s: %d", p, c)
		}
	}
	if c, _ := do(t, context.Background(), e.svc, "GET", "/v1/runs", ""); c != 403 {
		t.Fatalf("no principal: %d", c)
	}
	e.svc.DB = failing{}
	if c, _ := do(t, viewer, e.svc, "GET", "/v1/runs", ""); c != 503 {
		t.Fatalf("db down: %d", c)
	}
}

func TestMetricsSummary(t *testing.T) {
	e := newEnv(t)
	e.run(t, e.tid, e.envs["dev"], "r1", true)
	e.run(t, e.tid, e.envs["dev"], "r2", false)
	e.run(t, e.tid, e.envs["prod"], "r3", true)
	bg := context.Background()
	if _, err := e.db.Admin.Exec(bg, `UPDATE surya.agent_runs SET state = 'TASK_STATE_FAILED' WHERE id = 'r3'`); err != nil {
		t.Fatal(err)
	}
	dev := e.as(e.tid, e.envs["dev"], "worker", "agent_runtime")
	rec := audit.Recorder{DB: e.db.App}
	for _, ev := range []audit.Event{
		{Type: "llm.complete", Payload: map[string]any{"cost_micro_usd": 1200}},
		{Type: "llm.complete", Payload: map[string]any{"cost_micro_usd": 300}},
		{Type: "llm.cache_hit", Payload: map[string]any{"semantic": false}},
	} {
		if err := rec.Record(dev, ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := rec.Record(e.as(e.tid, e.envs["prod"], "w", "agent_runtime"), audit.Event{
		Type:    "llm.complete",
		Payload: map[string]any{"cost_micro_usd": 99999},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Admin.Exec(bg, `INSERT INTO surya.llm_budgets (tenant_id, environment_id, period_start,
		limit_micro_usd, spent_micro_usd) VALUES ($1, $2, date_trunc('month', now() AT TIME ZONE 'UTC')::date, 5000000, 1500)`,
		e.tid, e.envs["dev"]); err != nil {
		t.Fatal(err)
	}
	c, out := do(t, e.as(e.tid, e.envs["dev"], "vic", "viewer"), e.svc, "GET", "/v1/metrics/summary", "")
	if c != 200 {
		t.Fatalf("%d %v", c, out)
	}
	var m console.Metrics
	raw, _ := json.Marshal(out)
	_ = json.Unmarshal(raw, &m)
	if m.ActiveRuns != 1 || *m.SuccessRate != 1 || m.LLMCalls != 2 || m.CacheHits != 1 ||
		m.CostMicroUSD != 1500 || *m.BudgetMicroUSD != 5000000 || m.SpentMicroUSD != 1500 ||
		m.RunsByState["TASK_STATE_FAILED"] != 0 {
		t.Fatalf("metrics %+v", m)
	}
	if r := *m.CacheHitRate; r < 0.33 || r > 0.34 {
		t.Fatalf("hit rate %v", r)
	}
	// Prod has no budget row and one failed run.
	c, out = do(t, e.as(e.tid, e.envs["prod"], "vic", "viewer"), e.svc, "GET", "/v1/metrics/summary", "")
	if c != 200 || out["budget_limit_micro_usd"] != nil || out["success_rate"].(float64) != 0 {
		t.Fatalf("prod %d %v", c, out)
	}
}

type failing struct{}

func (failing) Begin(context.Context) (pgx.Tx, error) { return nil, errors.New("db down") }
