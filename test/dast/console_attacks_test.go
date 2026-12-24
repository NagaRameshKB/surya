//go:build dast

package dast

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// consoleRun inserts a run with one decision trace into tenant's dev environment.
func (at *agentTarget) consoleRun(tenant, id, summary string) {
	at.t.Helper()
	ids := at.tenants[tenant]
	ctx := context.Background()
	if _, err := at.db.Admin.Exec(ctx, `INSERT INTO surya.agent_runs (tenant_id, environment_id, id, agent, requested_by,
		state, finished_at) VALUES ($1, $2, $3, 'triage', 'alice', 'TASK_STATE_COMPLETED', now())`, ids[0], ids[1], id); err != nil {
		at.t.Fatal(err)
	}
	if _, err := at.db.Admin.Exec(ctx, `INSERT INTO surya.trace_events (tenant_id, environment_id, trace_id, span_id,
		run_id, agent, kind, reasoning_summary) VALUES ($1, $2, $3, $4, $5, 'triage', 'plan', $6)`,
		ids[0], ids[1], strings.Repeat("a", 32), strings.Repeat("b", 16), id, summary); err != nil {
		at.t.Fatal(err)
	}
}

func TestConsoleAPIAbuse(t *testing.T) {
	at := startAgent(t)
	at.consoleRun("acme", "acme-run", "acme secret plan")
	at.consoleRun("globex", "globex-run", "globex secret plan")
	paths := []string{
		"/v1/runs", "/v1/runs/acme-run", "/v1/runs/acme-run/events", "/v1/metrics/summary",
		"/v1/registry/tools", "/v1/registry/agents", "/v1/registry/unregistered",
	}
	forged := "Bearer " + b64(map[string]string{"alg": "none"}) + "." + b64(map[string]any{"sub": "x"}) + "."
	for _, p := range paths {
		for _, auth := range []string{"", forged, "Bearer " + at.is.Token(t, "surya-gw", nil)} {
			if r := at.send("GET", p, auth, "", "", nil); r.status != 401 {
				t.Errorf("GET %s with %.12q: %d", p, auth, r.status)
			}
		}
	}
	if r := at.send("POST", "/v1/studio/validate", "", "application/json", "{}", nil); r.status != 401 {
		t.Errorf("studio unauthenticated: %d", r.status)
	}
	// Cross-tenant: globex's viewer sees only globex, by list, by id and by stream.
	gv := at.tok("globex", "gina", "viewer")
	r := at.send("GET", "/v1/runs", gv, "", "", nil)
	if r.status != 200 || strings.Contains(r.body, "acme") || !strings.Contains(r.body, "globex-run") {
		t.Errorf("globex list %d %s", r.status, r.body)
	}
	for _, p := range []string{"/v1/runs/acme-run", "/v1/runs/acme-run/events"} {
		if r := at.send("GET", p, gv, "", "", nil); r.status != 404 || strings.Contains(r.body, "acme secret") {
			t.Errorf("globex reads %s: %d %s", p, r.status, r.body)
		}
	}
	// A finished run's stream sends the run, its trace and the end, then closes.
	av := at.tok("acme", "vic", "viewer")
	r = at.send("GET", "/v1/runs/acme-run/events", av, "", "", nil)
	if r.status != 200 || !strings.Contains(r.body, "event: end") || !strings.Contains(r.body, "acme secret plan") {
		t.Errorf("stream %d %s", r.status, r.body)
	}
	// Injection and traversal through ids and filters.
	for _, p := range []string{
		"/v1/runs/acme-run'--", "/v1/runs/%2e%2e%2fadmin", "/v1/runs?state=1'+OR+'1'='1",
		"/v1/runs/" + strings.Repeat("x", 300),
	} {
		if r := at.send("GET", p, av, "", "", nil); r.status != 404 && r.status != 400 {
			t.Errorf("%s: %d", p, r.status)
		}
	}
	// The studio cannot write anything, and only valid JSON within bounds is read.
	for _, b := range []string{"", "[]", `{"files":{"x.yaml":1}}`, `{"files":{"a.yaml":"` + strings.Repeat("a", 3<<20) + `"}}`} {
		if r := at.send("POST", "/v1/studio/validate", av, "application/json", b, nil); r.status != 400 {
			t.Errorf("studio body %.20q: %d", b, r.status)
		}
	}
	for _, m := range []string{"PUT", "POST", "DELETE", "PATCH"} {
		if r := at.send(m, "/v1/registry/tools", av, "application/json", "{}", nil); r.status != 405 {
			t.Errorf("%s registry: %d", m, r.status)
		}
	}
	r = at.send("GET", "/v1/registry/tools", av, "", "", nil)
	var tools struct {
		Tools []map[string]any `json:"tools"`
	}
	if r.status != 200 || json.Unmarshal([]byte(r.body), &tools) != nil || len(tools.Tools) != 2 {
		t.Errorf("tools %d %s", r.status, r.body)
	}
	// The per-user stream cap holds against a flood of concurrent streams on a live run.
	ids := at.tenants["acme"]
	if _, err := at.db.Admin.Exec(context.Background(), `INSERT INTO surya.agent_runs (tenant_id, environment_id, id,
		agent, requested_by, state) VALUES ($1, $2, 'live', 'triage', 'alice', 'TASK_STATE_WORKING')`, ids[0], ids[1]); err != nil {
		t.Fatal(err)
	}
	statuses := make(chan int, 8)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for range 8 {
		go func() { statuses <- at.openStream(ctx, av, "/v1/runs/live/events") }()
	}
	refused := 0
	for range 8 {
		if <-statuses == 429 {
			refused++
		}
	}
	if refused != 4 {
		t.Errorf("stream cap: %d of 8 refused, want 4", refused)
	}
}

// openStream opens a live stream and leaves it open until ctx ends; it returns the status.
func (at *agentTarget) openStream(ctx context.Context, auth, path string) int {
	req, err := http.NewRequestWithContext(ctx, "GET", at.url+path, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("Authorization", auth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	go func() {
		<-ctx.Done()
		resp.Body.Close()
	}()
	return resp.StatusCode
}
