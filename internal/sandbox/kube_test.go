package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type apiserver struct {
	mu      sync.Mutex
	objects map[string][]map[string]any // kind -> items
	deleted []string
	auth    []string
	fail    bool
}

func (a *apiserver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.auth = append(a.auth, r.Header.Get("Authorization"))
	if a.fail {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	kind := "Pod"
	if strings.Contains(r.URL.Path, "ciliumnetworkpolicies") {
		kind = "CiliumNetworkPolicy"
	}
	switch r.Method {
	case http.MethodGet:
		if r.URL.Query().Get("labelSelector") != LabelTask {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": a.objects[kind]})
	case http.MethodDelete:
		name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		a.deleted = append(a.deleted, kind+"/"+name)
		if name == "gone" {
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func item(name, task, deadline string) map[string]any {
	return map[string]any{"metadata": map[string]any{
		"name": name, "labels": map[string]string{LabelTask: task}, "annotations": map[string]string{AnnotDeadline: deadline},
	}}
}

func kube(t *testing.T, a *apiserver) *Kube {
	t.Helper()
	srv := httptest.NewTLSServer(a)
	t.Cleanup(srv.Close)
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Kube{BaseURL: srv.URL, Namespace: "surya-sandboxes", TokenFile: tok, Client: srv.Client()}
}

func TestKubeKillAndReap(t *testing.T) {
	future := time.Now().Add(time.Hour).Format(time.RFC3339)
	a := &apiserver{objects: map[string][]map[string]any{
		"Pod":                 {item("sb-t1", "t1", future), item("sb-t2", "t2", "2000-01-01T00:00:00Z")},
		"CiliumNetworkPolicy": {item("sb-t1", "t1", future)},
	}}
	k := kube(t, a)
	n, err := Kill(context.Background(), k, "t1")
	if err != nil || n != 2 || strings.Join(a.deleted, ",") != "Pod/sb-t1,CiliumNetworkPolicy/sb-t1" {
		t.Fatalf("kill: %d %v %v", n, err, a.deleted)
	}
	if a.auth[0] != "Bearer sa-token" {
		t.Fatalf("auth header %q", a.auth[0])
	}
	a.deleted = nil
	n, err = Reap(context.Background(), k, time.Now(), func(string) bool { return true })
	if err != nil || n != 1 || a.deleted[0] != "Pod/sb-t2" {
		t.Fatalf("reap: %d %v %v", n, err, a.deleted)
	}
	if err := k.Delete(context.Background(), "Pod", "gone"); err != nil {
		t.Fatalf("already deleted: %v", err)
	}
	for _, bad := range [][2]string{{"Secret", "x"}, {"Pod", "../../secrets/x"}, {"Pod", "Upper"}} {
		if err := k.Delete(context.Background(), bad[0], bad[1]); !errors.Is(err, ErrKube) {
			t.Errorf("%v accepted: %v", bad, err)
		}
	}
	if _, err := k.List(context.Background(), "bad key"); !errors.Is(err, ErrKube) {
		t.Error("bad label key accepted")
	}
	a.fail = true
	if _, err := Kill(context.Background(), k, ""); !errors.Is(err, ErrKube) {
		t.Errorf("forbidden list: %v", err)
	}
	if err := k.Delete(context.Background(), "Pod", "x"); !errors.Is(err, ErrKube) {
		t.Errorf("forbidden delete: %v", err)
	}
	k.TokenFile = "/nonexistent"
	if _, err := k.List(context.Background(), LabelTask); !errors.Is(err, ErrKube) {
		t.Errorf("missing token: %v", err)
	}
}

func TestRunReaperStops(t *testing.T) {
	a := &apiserver{objects: map[string][]map[string]any{"Pod": {item("sb-x", "x", "bad")}}}
	k := kube(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	errs := 0
	go func() { RunReaper(ctx, k, 5*time.Millisecond, func(error) { errs++ }); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		a.mu.Lock()
		n := len(a.deleted)
		a.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	// A delete request the reaper abandoned on cancel can still be in the
	// handler, so read the fake API server's state under its lock.
	a.mu.Lock()
	deleted := append([]string(nil), a.deleted...)
	a.mu.Unlock()
	if len(deleted) == 0 || deleted[0] != "Pod/sb-x" {
		t.Fatalf("reaper deleted %v", deleted)
	}
}
