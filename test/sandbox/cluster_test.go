//go:build sandbox

// Package sandbox runs the sandbox module against a real Kubernetes cluster (kind in CI,
// scripts/sandbox-kind.sh): gVisor as the RuntimeClass, Cilium for CiliumNetworkPolicy. The
// manifests come from sandbox.Build and the deletions from sandbox.Kube, as in surya-agentgw.
package sandbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/sandbox"
)

// probeImage runs the egress probe: curl (curl licence, MIT-style), pinned by digest.
const probeImage = "docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c"

// cluster is the API endpoint and service-account token the CI job prepared.
type cluster struct {
	*sandbox.Kube
}

func connect(t *testing.T) cluster {
	t.Helper()
	get := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s is not set: run this suite through scripts/sandbox-kind.sh (make test-sandbox)", k)
		}
		return v
	}
	pem, err := os.ReadFile(filepath.Clean(get("SURYA_SANDBOX_CA")))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("SURYA_SANDBOX_CA holds no certificate")
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}}
	return cluster{&sandbox.Kube{
		BaseURL: get("SURYA_SANDBOX_API"), Namespace: get("SURYA_SANDBOX_NS"),
		TokenFile: get("SURYA_SANDBOX_TOKEN"), Client: client,
	}}
}

// call makes one API request with the same token and CA as sandbox.Kube.
func (c cluster) call(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	tok, err := os.ReadFile(c.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, strings.TrimSuffix(c.BaseURL, "/")+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

// apply creates the sandbox's network policy (when withPolicy) and then its pod, the order a
// sandbox must start in. It returns the pod creation status and body.
func (c cluster) apply(t *testing.T, s sandbox.Spec, withPolicy bool) (int, []byte) {
	t.Helper()
	if withPolicy {
		if st, b := c.call(t, "POST", "/apis/cilium.io/v2/namespaces/"+c.Namespace+"/ciliumnetworkpolicies", s.NetworkPolicy); st != http.StatusCreated {
			t.Fatalf("network policy: %d %s", st, b)
		}
	}
	return c.call(t, "POST", "/api/v1/namespaces/"+c.Namespace+"/pods", s.Pod)
}

// finish waits for pod name to end and returns its phase and log.
func (c cluster) finish(t *testing.T, name string) (string, string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Minute)
	for {
		st, raw := c.call(t, "GET", "/api/v1/namespaces/"+c.Namespace+"/pods/"+name, nil)
		var pod struct {
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		}
		_ = json.Unmarshal(raw, &pod)
		if st == http.StatusOK && (pod.Status.Phase == "Succeeded" || pod.Status.Phase == "Failed") {
			_, logs := c.call(t, "GET", "/api/v1/namespaces/"+c.Namespace+"/pods/"+name+"/log", nil)
			if pod.Status.Phase == "Failed" { // keep the reason with the log for the assertion messages
				_, ev := c.call(t, "GET", "/api/v1/namespaces/"+c.Namespace+"/events?fieldSelector=involvedObject.name%3D"+name, nil)
				logs = append(logs, fmt.Sprintf("\npod: %s\nevents: %s", raw, ev)...)
			}
			return pod.Status.Phase, string(logs)
		}
		if time.Now().After(deadline) {
			_, ev := c.call(t, "GET", "/api/v1/namespaces/"+c.Namespace+"/events?fieldSelector=involvedObject.name%3D"+name, nil)
			t.Fatalf("pod %s did not finish (status %d, phase %q): %s\nevents: %s", name, st, pod.Status.Phase, raw, ev)
		}
		time.Sleep(2 * time.Second)
	}
}

// kill deletes a task's sandbox objects and waits until the API no longer lists them, so the
// next test starts from an empty namespace (a deleted pod is listed until the kubelet confirms).
func (c cluster) kill(t *testing.T, task string) {
	t.Helper()
	ctx := context.Background()
	if _, err := sandbox.Kill(ctx, c.Kube, task); err != nil {
		t.Errorf("kill %s: %v", task, err)
	}
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
		objs, err := c.List(ctx, sandbox.LabelTask)
		if err != nil {
			t.Fatal(err)
		}
		left := 0
		for _, o := range objs {
			if o.Labels[sandbox.LabelTask] == task {
				left++
			}
		}
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d objects of %s still listed after kill", left, task)
		}
	}
}

func request(task string, now time.Time, ttl time.Duration, cmd string) sandbox.Request {
	return sandbox.Request{
		TaskID: task, TenantID: "acme", EnvironmentID: "dev", Tool: "demo-ops/probe", Image: probeImage,
		Command: []string{"sh", "-c", cmd}, LeaseTTL: ttl, Now: now,
	}
}

func uniq(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()%1_000_000_000)
}
