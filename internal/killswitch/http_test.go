package killswitch

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NagaRameshKB/surya/internal/tenancy"
)

// asHeader is a test-only authn: X-Test-As = "<subject>|<env kind>|<acr>|<role>".
func asHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := strings.Split(r.Header.Get("X-Test-As"), "|")
		if len(f) != 4 {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		ctx := op(f[0], f[1], f[2], f[3])
		next.ServeHTTP(w, r.WithContext(tenancy.WithPrincipal(r.Context(), mustP(ctx))))
	})
}

func mustP(ctx context.Context) tenancy.Principal { p, _ := tenancy.From(ctx); return p }

func TestHTTPRoutes(t *testing.T) {
	r := newRig(t, true)
	mux := http.NewServeMux()
	r.ctl.Routes(mux, asHeader, r.sw.State)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	do := func(method, path, as, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Test-As", as)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	ops1, ops2 := "ops1|prod|mfa|platform_operator", "ops2|prod|mfa|platform_operator"
	checks := []struct {
		method, path, as, body string
		want                   int
	}{
		{"POST", "/v1/halts/runs/" + runA, "alice|dev|pwd|operator", `{}`, 400},
		{"POST", "/v1/halts/runs/" + runA, "dev|dev|pwd|developer", `{"reason":"x"}`, 403},
		{"POST", "/v1/halts/runs/bad", "alice|dev|pwd|operator", `{"reason":"x"}`, 400},
		{"POST", "/v1/halts/runs/" + runA, "alice|dev|pwd|operator", `{"reason":"x"}`, 202},
		{"POST", "/v1/halts/agents/refunds", "dev|dev|pwd|developer", `{"reason":"x"}`, 403},
		{"POST", "/v1/halts/agents/refunds", "alice|dev|pwd|operator", `{}`, 400},
		{"POST", "/v1/halts/agents/Not%20One", "alice|dev|pwd|operator", `{"reason":"x"}`, 400},
		{"POST", "/v1/halts/agents/refunds", "alice|dev|pwd|operator", `{"reason":"x"}`, 202},
		{"GET", "/v1/halts/agents", "alice|dev|pwd|operator", ``, 200},
		{"GET", "/v1/halts/agents", "h|dev|pwd|hitl_reviewer", ``, 403},
		{"POST", "/v1/halts/agents/refunds/resume", "alice|dev|pwd|operator", `{"reason":"x"}`, 403},
		{"POST", "/v1/halts/agents/refunds/resume", "bob|dev|pwd|operator", `{"reason":"x"}`, 200},
		{"POST", "/v1/halts/agents/refunds/resume", "bob|dev|pwd|operator", `{"reason":"x"}`, 404},
		{"POST", "/v1/halts/global", "ops1|prod|pwd|platform_operator", `{"reason":"x"}`, 403},
		{"POST", "/v1/halts/global", ops1, `{"reason":"x"}`, 202},
		{"POST", "/v1/halts/global/lifts/" + runA + "/confirm", ops2, ``, 404},
	}
	for _, c := range checks {
		if got, body := do(c.method, c.path, c.as, c.body); got != c.want {
			t.Fatalf("%s %s as %s = %d %v, want %d", c.method, c.path, c.as, got, body, c.want)
		}
	}
	waitFor(t, "halted view", 1e9, func() bool { return r.sw.Check("") != nil })
	if _, st := do("GET", "/v1/halts/status", ops1, ""); st["global"] != "halted" {
		t.Fatalf("status = %v", st)
	}
	code, lr := do("POST", "/v1/halts/global/lifts", ops1, `{"reason":"done"}`)
	if code != 201 {
		t.Fatalf("lift request = %d", code)
	}
	id, _ := lr["id"].(string)
	if code, _ := do("POST", "/v1/halts/global/lifts/"+id+"/confirm", ops1, ``); code != 403 {
		t.Fatalf("self-confirm = %d", code)
	}
	if code, _ := do("POST", "/v1/halts/global/lifts/"+id+"/confirm", ops2, ``); code != 200 {
		t.Fatalf("confirm = %d", code)
	}
	waitFor(t, "running view", 1e9, func() bool { return r.sw.Check("") == nil })
	if _, st := do("GET", "/v1/halts/status", ops1, ""); st["global"] != "running" {
		t.Fatalf("status = %v", st)
	}
	r.au.fail.Store(true)
	if code, _ := do("POST", "/v1/halts/global/lifts", ops1, `{"reason":"x"}`); code != 503 {
		t.Fatalf("lift without audit = %d", code)
	}
}
