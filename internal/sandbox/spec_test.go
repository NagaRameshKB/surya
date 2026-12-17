package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const img = "registry.example/tools/demo-ops@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func req() Request {
	return Request{
		TaskID: "run-1-step-2", TenantID: "t", EnvironmentID: "e", Tool: "demo-ops/read_metrics",
		Image: img, EgressAllow: []string{"mcp.demo-ops.internal:443"}, LeaseTTL: 90 * time.Second,
		Now: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
	}
}

func get(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		switch c := cur.(type) {
		case map[string]any:
			cur = c[p]
		case []any:
			cur = c[0].(map[string]any)[p]
		}
	}
	return cur
}

func TestPodIsLockedDown(t *testing.T) {
	s, err := Build(req())
	if err != nil {
		t.Fatal(err)
	}
	p := s.Pod
	checks := map[string]any{
		"spec.runtimeClassName": "gvisor", "spec.automountServiceAccountToken": false,
		"spec.activeDeadlineSeconds": int64(90), "spec.hostNetwork": false, "spec.hostPID": false,
		"spec.securityContext.runAsNonRoot": true, "spec.securityContext.seccompProfile.type": "RuntimeDefault",
		"spec.containers.securityContext.readOnlyRootFilesystem":   true,
		"spec.containers.securityContext.allowPrivilegeEscalation": false,
		"spec.containers.securityContext.privileged":               false,
		"spec.restartPolicy": "Never",
	}
	for path, want := range checks {
		if got := get(p, strings.Split(path, ".")...); got != want {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	}
	if caps := get(p, "spec", "containers", "securityContext", "capabilities", "drop").([]any); caps[0] != "ALL" {
		t.Errorf("caps %v", caps)
	}
	raw, _ := json.Marshal(p)
	for _, banned := range []string{"hostPath", "serviceAccountName", `"secret"`, "projected", "privileged\":true"} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("pod contains %s", banned)
		}
	}
	if s.Deadline != req().Now.Add(90*time.Second) || get(p, "metadata", "annotations", AnnotDeadline) != "2026-12-13T00:01:30Z" {
		t.Errorf("deadline %v", s.Deadline)
	}
	r := req()
	r.Runtime, r.LeaseTTL = "kata", time.Hour
	s, _ = Build(r)
	if get(s.Pod, "spec", "runtimeClassName") != "kata" || get(s.Pod, "spec", "activeDeadlineSeconds") != int64(300) {
		t.Error("kata / ttl clamp")
	}
}

func TestEgressIsDefaultDeny(t *testing.T) {
	s, _ := Build(req())
	np := s.NetworkPolicy
	if get(np, "spec", "enableDefaultDeny", "egress") != true || get(np, "spec", "enableDefaultDeny", "ingress") != true {
		t.Fatal("default deny off")
	}
	eg := get(np, "spec", "egress").([]any)
	if len(eg) != 2 {
		t.Fatalf("egress rules %v", eg)
	}
	raw, _ := json.Marshal(np)
	if !strings.Contains(string(raw), `"toFQDNs":[{"matchName":"mcp.demo-ops.internal"}]`) ||
		!strings.Contains(string(raw), `"port":"443","protocol":"TCP"`) ||
		strings.Contains(string(raw), "toCIDR") || strings.Contains(string(raw), "toEntities") {
		t.Fatalf("policy %s", raw)
	}
	r := req()
	r.EgressAllow = nil
	s, _ = Build(r)
	if eg := get(s.NetworkPolicy, "spec", "egress").([]any); len(eg) != 1 {
		t.Fatalf("no-egress tool still reaches %v", eg)
	}
}

func TestRejectsWeakRequests(t *testing.T) {
	mut := map[string]func(*Request){
		"tag not digest": func(r *Request) { r.Image = "registry.example/tools/demo:latest" },
		"runc":           func(r *Request) { r.Runtime = "runc" },
		"ip egress":      func(r *Request) { r.EgressAllow = []string{"169.254.169.254:80"} },
		"wildcard":       func(r *Request) { r.EgressAllow = []string{"*.example.com:443"} },
		"no port":        func(r *Request) { r.EgressAllow = []string{"example.com"} },
		"bad port":       func(r *Request) { r.EgressAllow = []string{"example.com:0"} },
		"bad task":       func(r *Request) { r.TaskID = "Run_1" },
		"no tenant":      func(r *Request) { r.TenantID = "" },
	}
	for name, m := range mut {
		r := req()
		m(&r)
		if _, err := Build(r); !errors.Is(err, ErrSpec) {
			t.Errorf("%s accepted", name)
		}
	}
}

type fakeCluster struct {
	objs    []Object
	deleted []string
	failDel bool
}

func (f *fakeCluster) List(context.Context, string) ([]Object, error) { return f.objs, nil }

func (f *fakeCluster) Delete(_ context.Context, kind, name string) error {
	if f.failDel {
		return errors.New("api down")
	}
	f.deleted = append(f.deleted, kind+"/"+name)
	return nil
}

func TestReaper(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 5, 0, 0, time.UTC)
	obj := func(name, task, deadline string) Object {
		return Object{Kind: "Pod", Name: name, Labels: map[string]string{LabelTask: task}, Annots: map[string]string{AnnotDeadline: deadline}}
	}
	c := &fakeCluster{objs: []Object{
		obj("fresh", "a", "2026-12-13T00:06:00Z"), obj("expired", "b", "2026-12-13T00:04:00Z"),
		obj("orphan", "c", "2026-12-13T00:06:00Z"), obj("no-deadline", "d", ""),
	}}
	n, err := Reap(context.Background(), c, now, func(task string) bool { return task != "c" })
	if err != nil || n != 3 || strings.Join(c.deleted, ",") != "Pod/expired,Pod/orphan,Pod/no-deadline" {
		t.Fatalf("%d %v %v", n, c.deleted, err)
	}
	c.failDel = true
	if _, err := Reap(context.Background(), c, now, func(string) bool { return false }); err == nil {
		t.Fatal("delete failure hidden")
	}
}

// TestReaperKeepsLiveSandboxPolicy: the network policy carries the sandbox's deadline, so the
// reaper keeps a live sandbox's policy with its pod. Without it the policy read as "no
// deadline" and was deleted, leaving a running pod with open egress (found by test/sandbox).
func TestReaperKeepsLiveSandboxPolicy(t *testing.T) {
	r := req()
	s, err := Build(r)
	if err != nil {
		t.Fatal(err)
	}
	var objs []Object
	for kind, m := range map[string]map[string]any{"Pod": s.Pod, "CiliumNetworkPolicy": s.NetworkPolicy} {
		o := Object{Kind: kind, Name: get(m, "metadata", "name").(string), Labels: map[string]string{}, Annots: map[string]string{}}
		for k, v := range get(m, "metadata", "labels").(map[string]any) {
			o.Labels[k] = v.(string)
		}
		if a, ok := get(m, "metadata", "annotations").(map[string]any); ok {
			for k, v := range a {
				o.Annots[k] = v.(string)
			}
		}
		objs = append(objs, o)
	}
	c := &fakeCluster{objs: objs}
	if n, err := Reap(context.Background(), c, r.Now.Add(time.Second), func(string) bool { return true }); err != nil || n != 0 {
		t.Fatalf("reaper deleted %v of a live sandbox (%v)", c.deleted, err)
	}
	if n, err := Reap(context.Background(), c, s.Deadline.Add(time.Second), func(string) bool { return true }); err != nil || n != 2 {
		t.Fatalf("reaper deleted %v of an expired sandbox (%v), want pod and policy", c.deleted, err)
	}
}
