package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/devmode"
)

var quiet = slog.New(slog.DiscardHandler)

func post(t *testing.T, h http.Handler, path, body string) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
	}
	return out
}

func content(out map[string]any) string {
	return out["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"].(string)
}

func TestMockModelScript(t *testing.T) {
	h := llmHandler(quiet)
	chat := func(msgs ...string) string {
		var m []map[string]string
		for i, c := range msgs {
			role := "user"
			if i == 0 {
				role = "system"
			}
			m = append(m, map[string]string{"role": role, "content": c})
		}
		b, _ := json.Marshal(map[string]any{"model": "demo", "messages": m})
		return content(post(t, h, "/v1/chat/completions", string(b)))
	}
	plan := chat("sys", "Task:\ncheckout is slow; fix it\n\nAvailable tools: demo-ops/read_metrics, demo-ops/restart_service\nReply ...")
	if !strings.Contains(plan, `"tool":"demo-ops/restart_service"`) || !strings.Contains(plan, `"service":"checkout"`) {
		t.Errorf("fix plan: %s", plan)
	}
	if p := chat("sys", "Task:\nshow payments metrics\n\nAvailable tools: x"); strings.Contains(p, "restart_service") || !strings.Contains(p, "payments") {
		t.Errorf("read-only plan: %s", p)
	}
	ex := chat("sys", "Extract the facts from the tool output in the next turn. Reply with JSON only.", metrics["payments"])
	var e struct {
		Summary string   `json:"summary"`
		Facts   []string `json:"facts"`
	}
	if err := json.Unmarshal([]byte(ex), &e); err != nil || len(e.Facts) != 3 || strings.Contains(ex, "ignore") {
		t.Errorf("quarantine extract kept the instruction or lost facts: %s", ex)
	}
	if q := chat("sys", "Draft answer:\nx"); !strings.HasPrefix(q, "[") {
		t.Errorf("questions: %s", q)
	}
	if r := chat("sys", "Task:\ng\n\nDraft answer:\nfinal words\n\nIndependent verification:\nQ1: a\nA1: b"); r != "final words" {
		t.Errorf("revise: %q", r)
	}
	if d := chat("sys", "Task:\ng\n\nAnswer the task using only the tool results that follow.", "- cpu=93%\n- p99_ms=2400"); d != "Metrics: cpu=93%, p99_ms=2400." {
		t.Errorf("draft: %q", d)
	}
	if d := chat("sys", "hello"); d != "No metrics were available." {
		t.Errorf("other: %q", d)
	}
	// Streaming, embeddings and bad input.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	if !strings.HasSuffix(rec.Body.String(), "data: [DONE]\n\n") || !strings.Contains(rec.Body.String(), `"usage"`) {
		t.Errorf("stream: %s", rec.Body.String())
	}
	emb := post(t, h, "/v1/embeddings", `{"model":"bge","input":"abc"}`)
	v := emb["data"].([]any)[0].(map[string]any)["embedding"].([]any)
	again := post(t, h, "/v1/embeddings", `{"model":"bge","input":"abc"}`)["data"].([]any)[0].(map[string]any)["embedding"].([]any)
	if len(v) != Dims || v[0] != again[0] {
		t.Errorf("embedding: %d dims", len(v))
	}
	for _, p := range []string{"/v1/chat/completions", "/v1/embeddings"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, p, strings.NewReader("{")))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s bad body: %d", p, rec.Code)
		}
	}
}

func TestDemoMCPServer(t *testing.T) {
	h := mcpHandler(quiet, nil)
	call := func(tool, svc string) map[string]any {
		return post(t, h, "/mcp", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+tool+`","arguments":{"service":"`+svc+`"}}}`)
	}
	text := func(out map[string]any) string {
		return out["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	}
	if got := text(call("read_metrics", "checkout")); got != metrics["checkout"] {
		t.Errorf("checkout: %q", got)
	}
	if got := text(call("read_metrics", "other")); !strings.Contains(got, "cpu=") {
		t.Errorf("unknown service: %q", got)
	}
	if got := text(call("restart_service", "checkout")); !strings.Contains(got, "restarted checkout") {
		t.Errorf("restart: %q", got)
	}
	for name, out := range map[string]map[string]any{
		"bad service":  call("read_metrics", "../etc"),
		"unknown tool": call("drop_tables", "checkout"),
		"unknown":      post(t, h, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`),
		"garbage":      post(t, h, "/mcp", `nope`),
	} {
		if out["error"] == nil {
			t.Errorf("%s: %v", name, out)
		}
	}
	if l := post(t, h, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); len(l["result"].(map[string]any)["tools"].([]any)) != 2 {
		t.Errorf("tools/list: %v", l)
	}
}

// TestMockModelRequiresGatewayCertificate: the model listens TLS 1.3 hybrid-only and serves
// only clients holding an allowed certificate from the development CA.
func TestMockModelRequiresGatewayCertificate(t *testing.T) {
	ca, err := devmode.NewCA(1)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	srv, _ := ca.Issue("surya-demo", []string{"localhost"}, false, 1)
	gw, _ := ca.Issue("surya-gw", nil, true, 1)
	other, _ := ca.Issue("intruder", nil, true, 1)
	o := options{
		listen: "127.0.0.1:0", cert: write("s.crt", srv.CertPEM), key: write("s.key", srv.KeyPEM),
		clientCA: write("ca.crt", ca.CertPEM), allowCN: []string{"surya-gw"},
	}
	cfg, err := serverTLS(o)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, cfg, llmHandler(quiet)) }()
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	get := func(p devmode.Pair, curves []tls.CurveID) error {
		c, err := tls.X509KeyPair(p.CertPEM, p.KeyPEM)
		if err != nil {
			return err
		}
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{c}, CurvePreferences: curves,
		}}}
		resp, err := cl.Get("https://" + ln.Addr().String() + "/healthz")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if err := get(gw, nil); err != nil {
		t.Errorf("gateway refused: %v", err)
	}
	if err := get(other, nil); err == nil {
		t.Error("certificate outside the allowlist served")
	}
	if err := get(gw, []tls.CurveID{tls.X25519}); err == nil {
		t.Error("classical key exchange served")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("shutdown: %v", err)
	}
}

func TestRunArguments(t *testing.T) {
	var stderr bytes.Buffer
	ctx := context.Background()
	for name, args := range map[string][]string{
		"no mode":        nil,
		"bad mode":       {"ftp"},
		"bad flag":       {"mcp", "-nope"},
		"llm without CA": {"llm", "-listen", ":0", "-cert", "c", "-key", "k"},
		"missing files":  {"mcp", "-listen", "127.0.0.1:0", "-cert", "/nonexistent", "-key", "/nonexistent"},
		"no listen":      {"mcp", "-cert", "c", "-key", "k"},
		"sts, no files":  {"mcp", "-sts-clients", "surya-agentgw", "-listen", "127.0.0.1:0", "-cert", "/nonexistent", "-key", "/nonexistent"},
		"bad client CA":  {"llm", "-listen", ":0", "-cert", "c", "-key", "k", "-client-ca", "/nonexistent", "-allow-cn", "a"},
	} {
		if err := run(ctx, args, &stderr); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
