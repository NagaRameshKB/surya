//go:build quickstart

// Package quickstart runs against a running quick start (make test-quickstart brings one up
// with deploy/quickstart/quickstart.sh and removes it afterwards; docs/design/quickstart.md).
// It needs Docker. The walkthrough runs first; the outage tests then stop one dependency at a
// time and prove the gateways fail closed, and start it again.
package quickstart

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func root(t *testing.T) string {
	t.Helper()
	r, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// qs runs deploy/quickstart/quickstart.sh with args and returns its combined output.
func qs(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(filepath.Join(root(t), "deploy/quickstart/quickstart.sh"), args...) // #nosec G204 -- test-controlled args
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustQS(t *testing.T, args ...string) string {
	t.Helper()
	out, err := qs(t, args...)
	if err != nil {
		t.Fatalf("quickstart.sh %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// count runs a count query in the quick start's database as the admin role.
func count(t *testing.T, q string) int {
	t.Helper()
	out := mustQS(t, "compose", "exec", "-T", "postgres", "psql", "-U", "surya_admin", "-d", "surya", "-tAc", q)
	n, err := strconv.Atoi(strings.TrimSpace(lastLine(out)))
	if err != nil {
		t.Fatalf("count %q: %v (%q)", q, err, out)
	}
	return n
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// outage stops service for the test and starts it again (waiting until it serves) afterwards.
func outage(t *testing.T, service string) {
	t.Helper()
	mustQS(t, "compose", "stop", service)
	t.Cleanup(func() { mustQS(t, "compose", "up", "-d", "--wait", service) })
}

const (
	tools    = "SELECT count(*) FROM surya.audit_records WHERE event_type IN ('tool.call', 'hitl.requested')"
	newRuns  = "SELECT count(*) FROM surya.agent_runs"
	failedQ  = "SELECT count(*) FROM surya.agent_runs WHERE state = 'TASK_STATE_FAILED'"
	agentURL = "https://127.0.0.1:8444"
)

func TestQuickstartWalkthrough(t *testing.T) {
	out := mustQS(t, "demo", "--auto")
	for _, want := range []string{
		"1. Blocked write", "2. Human approval", "3. Quarantined tool output", "nothing was restarted",
		"4. Kill-switch halt", "TASK_STATE_CANCELED without restarting search", "Done.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("walkthrough output lacks %q:\n%s", want, out)
		}
	}
}

// Dex down: nobody can sign in, no run starts, and the agent gateway refuses a token signed
// by a key it cannot fetch (no new sessions; a cached key set is never widened).
func TestQuickstartDexOutageFailsClosed(t *testing.T) {
	runs, calls := count(t, newRuns), count(t, tools)
	outage(t, "dex")
	if out, err := qs(t, "demo", "--auto"); err == nil {
		t.Fatalf("walkthrough succeeded with Dex down:\n%s", out)
	}
	if got := count(t, newRuns); got != runs {
		t.Errorf("runs went from %d to %d with the identity provider down", runs, got)
	}
	if got := count(t, tools); got != calls {
		t.Errorf("tool calls or approvals went from %d to %d with the identity provider down", calls, got)
	}
	resp := forgedA2A(t)
	if resp != http.StatusUnauthorized {
		t.Errorf("forged token during the Dex outage: status %d, want 401", resp)
	}
}

// Mock model down: the run fails before any tool call or approval request.
func TestQuickstartMockModelOutageFailsClosed(t *testing.T) {
	calls, failed := count(t, tools), count(t, failedQ)
	outage(t, "demo-llm")
	out, err := qs(t, "demo", "--auto")
	if err == nil || !strings.Contains(out, "TASK_STATE_FAILED") {
		t.Fatalf("walkthrough with the model down: err=%v, want a failed run:\n%s", err, out)
	}
	if got := count(t, tools); got != calls {
		t.Errorf("tool calls or approvals went from %d to %d with the model down", calls, got)
	}
	if got := count(t, failedQ); got != failed+1 {
		t.Errorf("failed runs went from %d to %d, want one more", failed, got)
	}
}

// The quick start's own gateway images refuse its development certificates and keys unless
// started with -development: the production command line cannot run on quick-start material.
func TestQuickstartDevMaterialRefusedWithoutFlag(t *testing.T) {
	q := filepath.Join(root(t), "deploy/compose/.quickstart")
	reg, ver := envOr("SURYA_REGISTRY", "localhost/surya"), envOr("SURYA_VERSION", "dev")
	for bin, cfg := range map[string]string{"surya-gw": "gateway.yaml", "surya-agentgw": "agentgw.yaml"} {
		cmd := exec.Command("docker", "run", "--rm", "--network", "none", // #nosec G204 -- fixed args
			"-v", filepath.Join(q, "config", cfg)+":/etc/surya/"+cfg+":ro",
			"-v", filepath.Join(q, "pki", bin)+":/etc/surya/tls:ro",
			"-v", filepath.Join(q, "pki", "ca.crt")+":/etc/surya/pki/ca.crt:ro",
			"-v", filepath.Join(q, "pki", bin)+":/etc/surya/pki/client:ro",
			"-e", "SURYA_DB_DSN=host=postgres sslmode=verify-full sslrootcert=/etc/surya/pki/ca.crt",
			reg+"/"+bin+":"+ver, "-config", "/etc/surya/"+cfg)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "development") {
			t.Errorf("%s without -development: err=%v, want a refusal naming development material:\n%s", bin, err, out)
		}
	}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// forgedA2A sends message:send with a well-formed RS256 token for the quick start's issuer and
// audience, signed by a key Dex never published, and returns the status code.
func forgedA2A(t *testing.T) int {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	now := time.Now().Unix()
	signing := enc(map[string]string{"alg": "RS256", "kid": "forged", "typ": "JWT"}) + "." + enc(map[string]any{
		"iss": "https://dex.localhost:5556/dex", "aud": "surya-agentgw", "sub": "forged", "iat": now, "exp": now + 300,
		"groups": []string{"surya:role:operator"},
	})
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, agentURL+"/message:send", bytes.NewBufferString(`{"message":{"role":"ROLE_USER","parts":[{"text":"x"}]}}`))
	req.Header.Set("Authorization", "Bearer "+signing+"."+base64.RawURLEncoding.EncodeToString(sig))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("A2A-Version", "1.0")
	resp, err := client(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func client(t *testing.T) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(filepath.Join(root(t), "deploy/compose/.quickstart/pki/ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13},
	}}
}
