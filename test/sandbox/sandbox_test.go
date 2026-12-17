//go:build sandbox

package sandbox

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/sandbox"
)

// probe prints the kernel the container sees, then whether it can reach the internet.
const probe = `cat /proc/version; if curl -sS --max-time 8 -o /dev/null https://1.1.1.1; then echo EGRESS_OPEN; else echo EGRESS_BLOCKED; fi`

// gvisorKernel marks the synthetic kernel gVisor's Sentry reports in /proc/version
// ("Linux version 4.19.0-gvisor ..."); a host kernel under runc never carries it.
const gvisorKernel = "-gvisor "

// TestSandboxPodIsolated (issue #45): a sandbox built by sandbox.Build runs under the gVisor
// RuntimeClass and its CiliumNetworkPolicy denies egress the tool manifest did not allow. The
// same pod without the policy reaches the internet, so the denial is the policy's doing.
func TestSandboxPodIsolated(t *testing.T) {
	c := connect(t)
	now := time.Now()
	run := func(task string, withPolicy bool) (string, string) {
		s, err := sandbox.Build(request(task, now, 120*time.Second, probe))
		if err != nil {
			t.Fatal(err)
		}
		if st, b := c.apply(t, s, withPolicy); st != http.StatusCreated {
			t.Fatalf("pod %s: %d %s", task, st, b)
		}
		t.Cleanup(func() { c.kill(t, task) })
		return c.finish(t, "sbx-"+task)
	}
	phase, logs := run(uniq("iso"), true)
	if !strings.Contains(logs, gvisorKernel) {
		t.Errorf("sandbox did not run under gVisor (phase %s): %s", phase, logs)
	}
	if !strings.Contains(logs, "EGRESS_BLOCKED") {
		t.Errorf("sandbox reached the internet through its network policy (phase %s): %s", phase, logs)
	}
	if _, control := run(uniq("ctl"), false); !strings.Contains(control, "EGRESS_OPEN") {
		t.Fatalf("control pod without a policy could not reach the internet, so the denial proves nothing: %s", control)
	}
}

// TestSandboxRuntimeClassRequired: a sandbox whose runtime the cluster does not offer (kata
// here) is refused at admission; it never falls back to runc.
func TestSandboxRuntimeClassRequired(t *testing.T) {
	c := connect(t)
	r := request(uniq("kata"), time.Now(), 60*time.Second, "true")
	r.Runtime = "kata"
	s, err := sandbox.Build(r)
	if err != nil {
		t.Fatal(err)
	}
	if st, b := c.apply(t, s, false); st == http.StatusCreated {
		c.kill(t, r.TaskID)
		t.Fatalf("pod with a missing RuntimeClass was admitted: %s", b)
	}
}

// TestSandboxReaperDeletes: the reaper deletes the pod and network policy of a sandbox past
// its deadline and keeps a live one; the kill switch's Kill then deletes the live one.
func TestSandboxReaperDeletes(t *testing.T) {
	c := connect(t)
	ctx := context.Background()
	if objs, err := c.List(ctx, sandbox.LabelTask); err != nil || len(objs) != 0 {
		t.Fatalf("namespace not empty before the reaper runs (%v): %v", err, objs)
	}
	expired, live := uniq("old"), uniq("live")
	for _, r := range []sandbox.Request{
		request(expired, time.Now().Add(-10*time.Minute), 60*time.Second, "sleep 600"),
		request(live, time.Now(), 300*time.Second, "sleep 600"),
	} {
		s, err := sandbox.Build(r)
		if err != nil {
			t.Fatal(err)
		}
		if st, b := c.apply(t, s, true); st != http.StatusCreated {
			t.Fatalf("%s: %d %s", r.TaskID, st, b)
		}
		t.Cleanup(func() { c.kill(t, r.TaskID) })
	}
	n, err := sandbox.Reap(ctx, c.Kube, time.Now(), func(string) bool { return true })
	if err != nil || n != 2 {
		t.Fatalf("reaper deleted %d objects (%v), want the expired pod and policy", n, err)
	}
	tasks := func() map[string]int {
		objs, err := c.List(ctx, sandbox.LabelTask)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, o := range objs {
			out[o.Labels[sandbox.LabelTask]]++
		}
		return out
	}
	if got := tasks(); got[expired] != 0 || got[live] != 2 {
		t.Fatalf("after reaping: %v", got)
	}
	if n, err := sandbox.Kill(ctx, c.Kube, live); err != nil || n != 2 {
		t.Fatalf("kill deleted %d objects (%v), want 2", n, err)
	}
	if got := tasks(); got[live] != 0 {
		t.Fatalf("after kill: %v", got)
	}
}
