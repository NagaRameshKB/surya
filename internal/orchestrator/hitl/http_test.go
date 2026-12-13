package hitl_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
)

// as is a test authn middleware that installs a fixed principal context.
func as(ctx context.Context) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(ctx)) })
	}
}

func do(t *testing.T, ctx context.Context, st *hitl.Store, method, path, body string) (int, map[string]any) {
	t.Helper()
	mux := http.NewServeMux()
	st.Routes(mux, as(ctx))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestApprovalsHTTP(t *testing.T) {
	e := newEnv(t)
	id, _ := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "", nil)
	bob := e.as("dev", "dev", "bob", "pwd", "hitl_reviewer")
	if c, out := do(t, bob, e.st, "GET", "/v1/approvals", ""); c != 200 || len(out["approvals"].([]any)) != 1 {
		t.Fatalf("list %d %v", c, out)
	}
	if c, out := do(t, bob, e.st, "GET", "/v1/approvals/"+id, ""); c != 200 || out["status"] != "pending" {
		t.Fatalf("get %d %v", c, out)
	}
	for _, p := range []string{"/v1/approvals/not-a-uuid", "/v1/approvals/00000000-0000-4000-8000-000000000000"} {
		if c, _ := do(t, bob, e.st, "GET", p, ""); c != 404 {
			t.Fatalf("%s: %d", p, c)
		}
	}
	for _, b := range []string{
		``, `{}`, `{"approve":true,"x":1}`, `{"approve":true} {}`,
		`{"approve":true,"reason":"` + strings.Repeat("r", 2000) + `"}`,
	} {
		if c, _ := do(t, bob, e.st, "POST", "/v1/approvals/"+id+"/decision", b); c != 400 {
			t.Fatalf("body %q: %d", b[:min(len(b), 20)], c)
		}
	}
	alice := e.as("dev", "dev", "alice", "mfa", "hitl_reviewer")
	if c, _ := do(t, alice, e.st, "POST", "/v1/approvals/"+id+"/decision", `{"approve":true}`); c != 403 {
		t.Fatalf("self approval: %d", c)
	}
	if c, out := do(t, bob, e.st, "POST", "/v1/approvals/"+id+"/decision", `{"approve":true,"reason":"ok"}`); c != 200 || out["status"] != "approved" {
		t.Fatalf("approve %d %v", c, out)
	}
	if c, _ := do(t, bob, e.st, "POST", "/v1/approvals/"+id+"/decision", `{"approve":false}`); c != 409 {
		t.Fatalf("second decision: %d", c)
	}
	e.st.DB = failing{}
	if c, _ := do(t, bob, e.st, "GET", "/v1/approvals", ""); c != 503 {
		t.Fatalf("db down: %d", c)
	}
}

type failing struct{}

func (failing) Begin(context.Context) (pgx.Tx, error) { return nil, errors.New("db down") }
