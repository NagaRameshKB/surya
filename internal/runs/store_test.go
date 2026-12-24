package runs_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/authz"
	"github.com/NagaRameshKB/surya/internal/runs"
	"github.com/NagaRameshKB/surya/internal/tenancy"
	"github.com/NagaRameshKB/surya/internal/testpg"
)

type env struct {
	db    *testpg.DB
	st    *runs.Store
	tid   string
	envs  map[string]string
	clock time.Time
}

func (e *env) as(envName, subject string, roles ...string) context.Context {
	return tenancy.WithPrincipal(context.Background(), tenancy.Principal{
		Issuer: "https://idp", Subject: subject, TenantID: e.tid, EnvironmentID: e.envs[envName],
		EnvKind: envName, Roles: roles,
	})
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := testpg.New(t)
	tid, envs := db.Seed(t, "acme", map[string]string{"dev": "dev", "testing": "testing", "prod": "prod"})
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{db: db, tid: tid, envs: envs, clock: time.Now()}
	e.st = &runs.Store{DB: db.App, Authz: az, Halt: open{}, Governor: open{}, Now: func() time.Time { return e.clock }}
	return e
}

func (e *env) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.Admin.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRegisterCheckFinish(t *testing.T) {
	e := newEnv(t)
	bot := e.as("dev", "agent:weather", "agent_client")
	r, err := e.st.Register(bot, "weather-assistant", "", runs.Launch{})
	if err != nil || len(r.ID) != 36 || r.State != runs.StateWorking || r.Agent != "weather-assistant" {
		t.Fatalf("register %+v %v", r, err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE id = $1 AND kind = 'client'
		AND requested_by = 'agent:weather' AND environment_id = $2`, r.ID, e.envs["dev"]); n != 1 {
		t.Fatalf("row %d", n)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'run.register'
		AND payload::jsonb->>'run_id' = $1`, r.ID); n != 1 {
		t.Fatalf("run.register audit %d", n)
	}
	if err := e.st.Check(bot, r.ID); err != nil {
		t.Fatalf("own run refused: %v", err)
	}
	for name, ctx := range map[string]context.Context{
		"other subject":     e.as("dev", "agent:other", "agent_client"),
		"other environment": e.as("prod", "agent:weather", "agent_client"),
	} {
		if err := e.st.Check(ctx, r.ID); !errors.Is(err, runs.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
		if err := e.st.Finish(ctx, r.ID, false); !errors.Is(err, runs.ErrNotFound) {
			t.Errorf("%s finished it: %v", name, err)
		}
	}
	for _, bad := range []string{"", "not-a-uuid", strings.ToUpper(r.ID), "00000000-0000-0000-0000-000000000000"} {
		if err := e.st.Check(bot, bad); !errors.Is(err, runs.ErrNotFound) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := e.st.Finish(bot, r.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Check(bot, r.ID); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("finished run still admitted: %v", err)
	}
	if err := e.st.Finish(bot, r.ID, false); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("finished twice: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs WHERE id = $1 AND state = 'TASK_STATE_FAILED'
		AND finished_at IS NOT NULL`, r.ID); n != 1 {
		t.Fatal("run not finished as failed")
	}
	if n := e.count(t, `SELECT count(*) FROM surya.audit_records WHERE event_type = 'run.finish'`); n != 1 {
		t.Fatalf("run.finish audits %d", n)
	}
}

func TestRegisterRefusals(t *testing.T) {
	e := newEnv(t)
	if _, err := e.st.Register(context.Background(), "a", "", runs.Launch{}); !errors.Is(err, runs.ErrForbidden) {
		t.Fatalf("no principal: %v", err)
	}
	if _, err := e.st.Register(e.as("dev", "v", "viewer"), "a", "", runs.Launch{}); !errors.Is(err, runs.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if _, err := e.st.Register(e.as("dev", "r", "agent_runtime"), "a", "", runs.Launch{}); !errors.Is(err, runs.ErrForbidden) {
		t.Fatalf("agent_runtime registers client runs: %v", err)
	}
	for _, agent := range []string{"", "a b", strings.Repeat("a", 129), "x\n"} {
		if _, err := e.st.Register(e.as("dev", "d", "developer"), agent, "", runs.Launch{}); !errors.Is(err, runs.ErrBadRequest) {
			t.Errorf("agent %q: %v", agent, err)
		}
	}
	if err := e.st.Check(context.Background(), "x"); !errors.Is(err, runs.ErrForbidden) {
		t.Fatalf("check without principal: %v", err)
	}
	if err := e.st.Finish(context.Background(), "x", false); !errors.Is(err, runs.ErrForbidden) {
		t.Fatalf("finish without principal: %v", err)
	}
	if err := e.st.Finish(e.as("dev", "d", "developer"), "x", false); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("finish bad id: %v", err)
	}
	if n := e.count(t, `SELECT count(*) FROM surya.agent_runs`); n != 0 {
		t.Fatalf("refused registrations left %d rows", n)
	}
}

func TestCheckCachesOnlyPositiveAnswersBriefly(t *testing.T) {
	e := newEnv(t)
	bot := e.as("dev", "agent:w", "agent_client")
	r, err := e.st.Register(bot, "w", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.Check(bot, r.ID); err != nil {
		t.Fatal(err)
	}
	// Finished elsewhere (another replica): this replica trusts its cache for at most CacheTTL.
	if _, err := e.db.Admin.Exec(context.Background(), `UPDATE surya.agent_runs SET state = 'TASK_STATE_COMPLETED' WHERE id = $1`, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Check(bot, r.ID); err != nil {
		t.Fatalf("within the cache window: %v", err)
	}
	e.clock = e.clock.Add(runs.CacheTTL + time.Second)
	if err := e.st.Check(bot, r.ID); !errors.Is(err, runs.ErrNotFound) {
		t.Fatalf("cache outlived its TTL: %v", err)
	}
}

func TestDatabaseOutageFailsClosed(t *testing.T) {
	e := newEnv(t)
	bot := e.as("dev", "agent:w", "agent_client")
	r, err := e.st.Register(bot, "w", "", runs.Launch{})
	if err != nil {
		t.Fatal(err)
	}
	e.db.App.Close()
	if err := e.st.Check(bot, r.ID); !errors.Is(err, runs.ErrUnavailable) {
		t.Fatalf("check during outage: %v", err)
	}
	if _, err := e.st.Register(bot, "w", "", runs.Launch{}); !errors.Is(err, runs.ErrUnavailable) {
		t.Fatalf("register during outage: %v", err)
	}
	if err := e.st.Finish(bot, r.ID, false); !errors.Is(err, runs.ErrUnavailable) {
		t.Fatalf("finish during outage: %v", err)
	}
}

func TestRoutes(t *testing.T) {
	e := newEnv(t)
	mux := http.NewServeMux()
	var as context.Context
	authn := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(as)) })
	}
	e.st.Routes(mux, authn)
	do := func(path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		mux.ServeHTTP(w, r)
		return w
	}
	as = e.as("dev", "agent:w", "agent_client")
	w := do("/v1/runs", `{"agent":"w"}`)
	if w.Code != 201 || !strings.Contains(w.Body.String(), `"run_id":"`) {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	id := w.Body.String()[strings.Index(w.Body.String(), `"run_id":"`)+10:][:36]
	for body, want := range map[string]int{
		`{"agent":"a b"}`: 400, `{"agent":"w","x":1}`: 400, `nope`: 400,
	} {
		if w := do("/v1/runs", body); w.Code != want {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	as = e.as("dev", "viewer", "viewer")
	if w := do("/v1/runs", `{"agent":"w"}`); w.Code != 403 {
		t.Fatalf("viewer: %d", w.Code)
	}
	if w := do("/v1/runs/"+id+"/finish", `{"outcome":"completed"}`); w.Code != 404 {
		t.Fatalf("foreign finish: %d", w.Code)
	}
	as = e.as("dev", "agent:w", "agent_client")
	if w := do("/v1/runs/"+id+"/finish", `{"outcome":"done"}`); w.Code != 400 {
		t.Fatalf("bad outcome: %d", w.Code)
	}
	if w := do("/v1/runs/"+id+"/finish", `{"outcome":"completed"}`); w.Code != 200 {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	e.db.App.Close()
	if w := do("/v1/runs", `{"agent":"w"}`); w.Code != 503 || strings.Contains(w.Body.String(), "pool") {
		t.Fatalf("outage: %d %s", w.Code, w.Body)
	}
}

// A registered agent's run is named by its login; the request may leave the name out.
func TestRegisterTakesTheNameFromTheLogin(t *testing.T) {
	e := newEnv(t)
	az, err := authz.New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bound := authz.Agent{Registration: "required", Name: "refunds"}
	az.Agents = func(context.Context) (authz.Agent, error) { return bound, nil }
	e.st.Authz = az
	bot := e.as("dev", "svc", "agent_client")
	for _, name := range []string{"", "refunds"} {
		if r, err := e.st.Register(bot, name, "", runs.Launch{Mode: runs.LaunchService}); err != nil || r.Agent != "refunds" {
			t.Fatalf("%q: %+v %v", name, r, err)
		}
	}
	if _, err := e.st.Register(bot, "payroll", "", runs.Launch{Mode: runs.LaunchService}); !errors.Is(err, runs.ErrForbidden) {
		t.Fatalf("another agent's name: %v", err)
	}
	bound = authz.Agent{Registration: "required"}
	if _, err := e.st.Register(bot, "refunds", "", runs.Launch{Mode: runs.LaunchService}); !errors.Is(err, runs.ErrForbidden) {
		t.Fatalf("unregistered login: %v", err)
	}
	bound = authz.Agent{Registration: "report"}
	if _, err := e.st.Register(bot, "", "", runs.Launch{Mode: runs.LaunchService}); !errors.Is(err, runs.ErrBadRequest) {
		t.Fatalf("no name at all: %v", err)
	}
}
