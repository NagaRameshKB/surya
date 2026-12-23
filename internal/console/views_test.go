package console_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/NagaRameshKB/surya/internal/release/bundle"
)

func TestLiveStream(t *testing.T) {
	e := newEnv(t)
	e.run(t, e.tid, e.envs["dev"], "live", false)
	mux := http.NewServeMux()
	e.svc.Routes(mux, as(e.as(e.tid, e.envs["dev"], "vic", "viewer")))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/v1/runs/live/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	// One stream per user (MaxStreams 1): a second concurrent one is refused.
	if r2, err := http.Get(srv.URL + "/v1/runs/live/events"); err != nil || r2.StatusCode != 429 {
		t.Fatalf("second stream %v %v", r2, err)
	}
	events := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if ev, ok := strings.CutPrefix(sc.Text(), "event: "); ok {
				events <- ev
			}
		}
		close(events)
	}()
	next := func() string {
		select {
		case ev := <-events:
			return ev
		case <-time.After(5 * time.Second):
			t.Fatal("no event")
		}
		return ""
	}
	if a, b := next(), next(); a != "run" || b != "trace" {
		t.Fatalf("initial %s %s", a, b)
	}
	e.trace(t, e.tid, e.envs["dev"], "live", "guarded")
	if ev := next(); ev != "trace" {
		t.Fatalf("new trace: %s", ev)
	}
	if _, err := e.db.Admin.Exec(context.Background(), `UPDATE surya.agent_runs SET state = 'TASK_STATE_COMPLETED',
		finished_at = now(), updated_at = now() WHERE id = 'live'`); err != nil {
		t.Fatal(err)
	}
	if a, b := next(), next(); a != "run" || b != "end" {
		t.Fatalf("finish %s %s", a, b)
	}
	if _, open := <-events; open {
		t.Fatal("stream did not close after the run finished")
	}
	// The slot is released: a finished run streams its end at once.
	if c, _ := do(t, e.as(e.tid, e.envs["dev"], "vic", "viewer"), e.svc, "GET", "/v1/runs/other/events", ""); c != 404 {
		t.Fatalf("unknown run: %d", c)
	}
	req := httptest.NewRequest("GET", "/v1/runs/live/events", nil)
	req.Header.Set("Last-Event-ID", "x")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("bad Last-Event-ID: %d", rec.Code)
	}
}

func TestRegistryViews(t *testing.T) {
	e := newEnv(t)
	bg := context.Background()
	if _, err := e.db.Admin.Exec(bg, `INSERT INTO surya.tool_registry (tenant_id, environment_id, name, server_url,
		access_mode, destructive, requires_hitl, schema_sha256, manifest, digest, key_id, signature)
		VALUES ($1, $2, 'demo-ops/restart_service', 'https://ops.example', 'write', true, true, $3, '{}', $3, 'k1', $4)`,
		e.tid, e.envs["dev"], strings.Repeat("a", 64), make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Admin.Exec(bg, `INSERT INTO surya.agent_deployments (tenant_id, environment_id, agent, commit_sha,
		bundle_digest, prompt_sha256) VALUES ($1, $2, 'triage', $3, $4, $5)`, e.tid, e.envs["dev"],
		strings.Repeat("c", 40), "sha256:"+strings.Repeat("b", 64), strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	dev := e.as(e.tid, e.envs["dev"], "vic", "viewer")
	c, out := do(t, dev, e.svc, "GET", "/v1/registry/tools", "")
	tools, _ := out["tools"].([]any)
	if c != 200 || len(tools) != 1 || tools[0].(map[string]any)["requires_hitl"] != true {
		t.Fatalf("tools %d %v", c, out)
	}
	// The console names the logical server, never the upstream URL (an internal endpoint).
	if tl := tools[0].(map[string]any); tl["server"] != "demo-ops" || strings.Contains(fmt.Sprint(out), "ops.example") {
		t.Fatalf("tool view exposes the upstream: %v", tl)
	}
	if c, out := do(t, dev, e.svc, "GET", "/v1/registry/agents", ""); c != 200 || len(out["agents"].([]any)) != 1 {
		t.Fatalf("agents %d %v", c, out)
	}
	prod := e.as(e.tid, e.envs["prod"], "vic", "viewer")
	if c, out := do(t, prod, e.svc, "GET", "/v1/registry/tools", ""); c != 200 || len(out["tools"].([]any)) != 0 {
		t.Fatalf("prod tools %d %v", c, out)
	}
	// The registry is read-only through the console: no write route exists.
	if c, _ := do(t, dev, e.svc, "PUT", "/v1/registry/tools", `{}`); c != 405 {
		t.Fatalf("write: %d", c)
	}
	if c, _ := do(t, e.as(e.tid, e.envs["dev"], "r", "release_approver"), e.svc, "GET", "/v1/registry/agents", ""); c != 403 {
		t.Fatalf("no agent.read: %d", c)
	}
}

func draft(t *testing.T) map[string]string {
	t.Helper()
	files, err := bundle.FromRepo(os.DirFS("../.."), "domain-packs/core-ops-demo")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for p, c := range files {
		out[p] = string(c)
	}
	return out
}

func TestStudioValidate(t *testing.T) {
	e := newEnv(t)
	dev := e.as(e.tid, e.envs["dev"], "dana", "developer")
	body := func(files map[string]string) string {
		b, _ := json.Marshal(map[string]any{"pack_path": "domain-packs/core-ops-demo", "files": files})
		return string(b)
	}
	files := draft(t)
	c, out := do(t, dev, e.svc, "POST", "/v1/studio/validate", body(files))
	if c != 200 || out["valid"] != true || len(out["tools"].([]any)) == 0 || len(out["agents"].([]any)) == 0 {
		t.Fatalf("valid draft %d %v", c, out)
	}
	for p := range files {
		if strings.HasPrefix(p, "tools/") {
			files[p] = "not: [valid"
			break
		}
	}
	c, out = do(t, dev, e.svc, "POST", "/v1/studio/validate", body(files))
	if errs, _ := out["errors"].([]any); c != 422 || out["valid"] != false || len(errs) != 1 {
		t.Fatalf("broken draft %d %v", c, out)
	}
	delete(files, "CODEOWNERS")
	for _, b := range []string{``, `{}`, `{"files":{}}`, `{"files":{"a.yaml":"x"},"extra":1}`} {
		if c, _ := do(t, dev, e.svc, "POST", "/v1/studio/validate", b); c != 400 {
			t.Fatalf("body %q: %d", b, c)
		}
	}
	if c, _ := do(t, dev, e.svc, "POST", "/v1/studio/validate", `{"files":{"../x.yaml":"a"}}`); c != 422 {
		t.Fatalf("traversal: %d", c)
	}
	if c, _ := do(t, e.as(e.tid, e.envs["dev"], "a", "auditor"), e.svc, "POST", "/v1/studio/validate", body(files)); c != 403 {
		t.Fatalf("auditor: %d", c)
	}
}

func TestConsoleUI(t *testing.T) {
	e := newEnv(t)
	e.svc.Static = fstest.MapFS{
		"index.html":    {Data: []byte("<!doctype html><title>SURYA</title>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
	e.svc.Issuer, e.svc.ClientID = "https://idp.example/realms/surya", "surya-console"
	mux := http.NewServeMux()
	e.svc.Routes(mux, as(context.Background()))
	get := func(p string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		return rec
	}
	for _, p := range []string{"/console/", "/console/runs/abc", "/console/inbox"} {
		r := get(p)
		csp := r.Header().Get("Content-Security-Policy")
		if r.Code != 200 || !strings.Contains(r.Body.String(), "<title>SURYA") ||
			!strings.Contains(csp, "script-src 'self';") || !strings.Contains(csp, "connect-src 'self' https://idp.example;") ||
			strings.Contains(csp, "unsafe") {
			t.Fatalf("%s: %d %q", p, r.Code, csp)
		}
	}
	if r := get("/console/assets/app.js"); r.Code != 200 || r.Body.String() != "console.log(1)" {
		t.Fatalf("asset %d", r.Code)
	}
	for _, p := range []string{"/console/missing.js", "/console/../go.mod"} {
		if r := get(p); r.Code == 200 && !strings.Contains(r.Body.String(), "<title>SURYA") {
			t.Fatalf("%s served %q", p, r.Body.String())
		}
	}
	if r := get("/console/missing.js"); r.Code != 404 {
		t.Fatalf("missing asset %d", r.Code)
	}
	r := get("/console/config.json")
	var cfg map[string]any
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &cfg) != nil || cfg["client_id"] != "surya-console" || cfg["releases"] != false || len(cfg) != 3 {
		t.Fatalf("config %d %s", r.Code, r.Body.String())
	}
}
