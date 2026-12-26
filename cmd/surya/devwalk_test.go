package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGateway plays Dex's token endpoint and the agent gateway's A2A, approvals, runs and
// halts routes. quarantineRestarts makes the quarantine run plan a restart (a failed step).
type fakeGateway struct {
	mu                 sync.Mutex
	runs               map[string]string // run id -> text
	decided, halted    map[string]bool
	quarantineRestarts bool
	failBeforeApproval bool
	noTask, noToken    bool
	scopes             *[]string // scopes of the token requests, when set
}

func (f *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/token" {
		_ = r.ParseForm()
		if f.noToken {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if u, _, _ := r.BasicAuth(); u != "surya-quickstart-cli" || r.Form.Get("password") == "" {
			http.Error(w, "bad client", http.StatusUnauthorized)
			return
		}
		if f.scopes != nil {
			*f.scopes = append(*f.scopes, r.Form.Get("scope"))
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": "tok:" + r.Form.Get("username")})
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok:") {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/message:send":
		var m struct {
			Message struct {
				Parts []struct{ Text string } `json:"parts"`
			} `json:"message"`
		}
		_ = json.NewDecoder(r.Body).Decode(&m)
		if f.noTask {
			_, _ = w.Write([]byte(`{"message":{}}`))
			return
		}
		id := "run-" + string(rune('a'+len(f.runs)))
		f.runs[id] = m.Message.Parts[0].Text
		_ = json.NewEncoder(w).Encode(map[string]any{"task": map[string]string{"id": id}})
	case r.URL.Path == "/v1/approvals":
		var list []map[string]string
		for id, text := range f.runs {
			if strings.Contains(text, "fix it") && !f.decided[id] && !f.failBeforeApproval {
				list = append(list, map[string]string{"id": "appr-" + id, "run_id": id})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"approvals": list})
	case strings.HasPrefix(r.URL.Path, "/v1/approvals/"):
		f.decided[strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/approvals/appr-"), "/decision")] = true
	case strings.HasPrefix(r.URL.Path, "/v1/halts/runs/"):
		f.halted[strings.TrimPrefix(r.URL.Path, "/v1/halts/runs/")] = true
		w.WriteHeader(http.StatusAccepted)
	case strings.HasPrefix(r.URL.Path, "/v1/runs/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/runs/")
		st := map[string]any{"state": "TASK_STATE_INPUT_REQUIRED", "plan": []string{}}
		switch {
		case f.failBeforeApproval:
			st["state"] = "TASK_STATE_FAILED"
		case f.halted[id]:
			st["state"] = "TASK_STATE_CANCELED"
		case f.decided[id]:
			st["state"] = "TASK_STATE_COMPLETED"
		case strings.Contains(f.runs[id], "payments"):
			st["state"] = "TASK_STATE_COMPLETED"
			if f.quarantineRestarts {
				st["plan"] = []string{"demo-ops/restart_service"}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"run": st})
	default:
		http.NotFound(w, r)
	}
}

func walkAgainst(t *testing.T, f *fakeGateway, auto bool) (string, int) {
	t.Helper()
	dir := devInitDir(t)
	f.runs, f.decided, f.halted = map[string]string{}, map[string]bool{}, map[string]bool{}
	srv := httptest.NewUnstartedServer(f)
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "config/tls/tls.crt"), filepath.Join(dir, "config/tls/tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	url := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	var out bytes.Buffer
	w, err := newWalk(dir, url+"/", auto, 1500*time.Millisecond, &out)
	if err != nil {
		t.Fatal(err)
	}
	w.dex = url
	if err := w.run(context.Background()); err != nil {
		return out.String() + "\nerror: " + err.Error(), 1
	}
	return out.String(), 0
}

func TestDevWalkthrough(t *testing.T) {
	out, code := walkAgainst(t, &fakeGateway{}, true)
	if code != 0 || !strings.Contains(out, "4. Kill-switch halt") || !strings.Contains(out, "TASK_STATE_CANCELED") {
		t.Fatalf("walkthrough: %d\n%s", code, out)
	}
	// A quarantine run that plans a restart, or a run that fails before its approval, fails
	// the walkthrough: it never reports an outcome it did not see.
	if out, code := walkAgainst(t, &fakeGateway{quarantineRestarts: true}, true); code == 0 || !strings.Contains(out, "quarantine: run ended") {
		t.Fatalf("restart after quarantine accepted:\n%s", out)
	}
	if out, code := walkAgainst(t, &fakeGateway{failBeforeApproval: true}, true); code == 0 || !strings.Contains(out, "TASK_STATE_FAILED before asking") {
		t.Fatalf("failed run accepted:\n%s", out)
	}
	// Without --auto nobody approves here: the step times out and says so.
	if out, code := walkAgainst(t, &fakeGateway{}, false); code == 0 || !strings.Contains(out, "approve it in Approvals") ||
		!strings.Contains(out, "still \"TASK_STATE_INPUT_REQUIRED\"") {
		t.Fatalf("unapproved run accepted:\n%s", out)
	}
	for _, f := range []*fakeGateway{{noTask: true}, {noToken: true}} {
		if out, code := walkAgainst(t, f, true); code == 0 || !strings.Contains(out, "no t") {
			t.Fatalf("missing task or token accepted:\n%s", out)
		}
	}
	var o, e bytes.Buffer
	if c := run(context.Background(), []string{"dev", "walkthrough", "--dir", t.TempDir()}, &o, &e, noEnv); c != 1 {
		t.Fatalf("walkthrough on an empty directory: %d", c)
	}
}

// An unreachable identity provider or gateway is an error, never a skipped step.
func TestDevWalkthroughUnreachable(t *testing.T) {
	dir := devInitDir(t)
	var out bytes.Buffer
	w, err := newWalk(dir, "https://127.0.0.1:1", true, time.Second, &out)
	if err != nil {
		t.Fatal(err)
	}
	w.dex = "https://127.0.0.1:1"
	if err := w.run(context.Background()); err == nil || !strings.Contains(err.Error(), "sign in as operator") {
		t.Fatalf("unreachable Dex: %v", err)
	}
	w.tokens["operator"] = "tok"
	if _, err := w.state(context.Background(), "r"); err == nil {
		t.Fatal("unreachable gateway: no error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleep(ctx, time.Hour); err == nil {
		t.Fatal("sleep ignored a cancelled context")
	}
}
