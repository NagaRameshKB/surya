package hitl_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/orchestrator/hitl"
)

const runA = "11111111-2222-4333-8444-555555555555"

// G2 of docs/design/client-adapters.md: repeating a call that waits for a decision reuses the
// open approval, also when the repeats race.
func TestRepeatedGatedCallReusesOpenApproval(t *testing.T) {
	e := newEnv(t)
	args := []byte(`{"service":"checkout"}`)
	ids := make([]string, 8)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", runA, args)
			if err != nil {
				t.Error(err)
			}
			ids[i] = id
		})
	}
	wg.Wait()
	for _, id := range ids[1:] {
		if id != ids[0] {
			t.Fatalf("racing repeats opened several approvals: %v", ids)
		}
	}
	if p, _ := e.st.Pending(e.requester); len(p) != 1 {
		t.Fatalf("inbox has %d entries", len(p))
	}
	var n int
	if err := e.db.Admin.QueryRow(context.Background(), `SELECT count(*) FROM surya.audit_records WHERE event_type = 'hitl.requested'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("hitl.requested audits %d %v", n, err)
	}
	// Anything that differs is a new approval: run, requester, digest, arguments.
	other := map[string]func() (string, error){
		"no run": func() (string, error) {
			return e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", "", args)
		},
		"requester": func() (string, error) {
			return e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "carol", runA, args)
		},
		"digest": func() (string, error) {
			return e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", strings.Repeat("e", 64), "alice", runA, args)
		},
		"arguments": func() (string, error) {
			return e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", runA, []byte(`{"service":"search"}`))
		},
		"other tool": func() (string, error) {
			return e.st.Request(e.requester, "demo-ops", "demo-ops/notify", digest, "alice", runA, args)
		},
	}
	for name, f := range other {
		if id, err := f(); err != nil || id == ids[0] {
			t.Errorf("%s reused the approval: %s %v", name, id, err)
		}
	}
	// Once decided (or expired), a repeat opens a new one.
	bob := e.as("dev", "dev", "bob", "pwd", "hitl_reviewer")
	if _, err := e.st.Decide(bob, ids[0], false, "no"); err != nil {
		t.Fatal(err)
	}
	if id, _ := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", runA, args); id == ids[0] {
		t.Fatal("a decided approval was reopened")
	}
}

// G3: the requester sees the outcome of their approval, nobody else sees anything.
func TestRequesterApprovalStatus(t *testing.T) {
	e := newEnv(t)
	id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", runA, []byte(`{"to":"x@example.com"}`))
	if err != nil {
		t.Fatal(err)
	}
	st, err := e.st.StatusOf(e.requester, runA, id, 0)
	if err != nil || st.Status != "pending" || st.ExpiresAt.IsZero() {
		t.Fatalf("pending: %+v %v", st, err)
	}
	for name, c := range map[string]struct {
		ctx      context.Context
		run, aid string
	}{
		"other subject":     {e.as("dev", "dev", "carol", "pwd", "operator"), runA, id},
		"reviewer":          {e.as("dev", "dev", "bob", "mfa", "hitl_reviewer"), runA, id},
		"other environment": {e.as("prod", "prod", "alice", "pwd", "operator"), runA, id},
		"other run":         {e.requester, "99999999-2222-4333-8444-555555555555", id},
		"no run":            {e.requester, "", id},
		"bad id":            {e.requester, runA, "x"},
	} {
		if _, err := e.st.StatusOf(c.ctx, c.run, c.aid, 0); !errors.Is(err, hitl.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.st.StatusOf(context.Background(), runA, id, 0); !errors.Is(err, hitl.ErrForbidden) {
		t.Fatalf("no principal: %v", err)
	}
	// A long-poll returns as soon as the reviewer decides.
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = e.st.Decide(e.as("dev", "dev", "bob", "pwd", "hitl_reviewer"), id, true, "ok")
	}()
	start := time.Now()
	st, err = e.st.StatusOf(e.requester, runA, id, 10*time.Second)
	if err != nil || st.Status != "approved" || time.Since(start) > 5*time.Second {
		t.Fatalf("long-poll: %+v %v after %v", st, err, time.Since(start))
	}
	e.clock = e.clock.Add(2 * time.Hour)
	id2, _ := e.st.Request(e.as("dev", "dev", "alice", "pwd", "operator"), "demo-ops", "demo-ops/notify", digest, "alice", runA, nil)
	e.clock = e.clock.Add(2 * time.Hour)
	if st, _ := e.st.StatusOf(e.requester, runA, id2, 0); st.Status != "expired" {
		t.Fatalf("expired pending shows %q", st.Status)
	}
}

func TestApprovalStatusRoute(t *testing.T) {
	e := newEnv(t)
	id, err := e.st.Request(e.requester, "demo-ops", "demo-ops/restart_service", digest, "alice", runA, []byte(`{"secret":"s3cr3t"}`))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	as := e.requester
	e.st.Routes(mux, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r.WithContext(as)) })
	})
	get := func(q string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/runs/"+runA+"/approvals/"+id+q, nil))
		return w
	}
	w := get("?wait=0")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"pending"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, leak := range []string{"s3cr3t", "demo-ops", "alice", "args", "reason"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("status leaks %q: %s", leak, w.Body)
		}
	}
	for _, q := range []string{"?wait=31", "?wait=-1", "?wait=x"} {
		if w := get(q); w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	as = e.as("dev", "dev", "carol", "pwd", "operator")
	if w := get(""); w.Code != 404 {
		t.Fatalf("other subject: %d", w.Code)
	}
}
