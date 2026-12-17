//go:build dast

package dast

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/httpx"
	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

// serveTLS serves h the way both gateway binaries do (gwconfig.Server + httpx.Serve) with
// post_quantum_tls: required, and returns the address and the server certificate.
func serveTLS(t *testing.T, h http.Handler) (string, tlstest.Files) {
	t.Helper()
	cert := tlstest.Issue(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- httpx.Serve(ctx, gwconfig.Server(addr, h, tlspolicy.Required), cert.CertFile, cert.KeyFile,
			slog.New(slog.DiscardHandler))
	}()
	t.Cleanup(func() { cancel(); <-done })
	for i := 0; ; i++ {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
			return addr, cert
		}
		if i == 50 {
			t.Fatalf("listener %s never came up: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// probe makes one HTTPS request to addr with the client config edited by edit.
func probe(t *testing.T, addr string, cert tlstest.Files, edit func(*tls.Config)) (*http.Response, error) {
	t.Helper()
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(cert.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	roots.AppendCertsFromPEM(pem)
	c := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if edit != nil {
		edit(c)
	}
	tr := &http.Transport{TLSClientConfig: c}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + addr + "/v1/models")
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp, nil
}

// TestTLSDowngradeRefused closes the tlspolicy suite gap (issue #45): running surya-gw and
// surya-agentgw listeners with post_quantum_tls: required refuse TLS 1.2 and classical-only
// key exchange, and a gateway in required mode refuses a model server that offers only TLS 1.2
// or only classical groups: the call fails closed and the model is never reached.
func TestTLSDowngradeRefused(t *testing.T) {
	downgrades := map[string]func(*tls.Config){
		"tls 1.2":          func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
		"classical groups": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} },
	}
	for name, h := range map[string]http.Handler{"surya-gw": start(t).handler, "surya-agentgw": startAgent(t).handler} {
		addr, cert := serveTLS(t, h)
		resp, err := probe(t, addr, cert, nil)
		if err != nil {
			t.Fatalf("%s: hybrid client refused: %v", name, err)
		}
		if resp.TLS.Version != tls.VersionTLS13 || !(tlspolicy.Result{Group: resp.TLS.CurveID}).Hybrid() {
			t.Errorf("%s negotiated %x / %v", name, resp.TLS.Version, resp.TLS.CurveID)
		}
		for d, edit := range downgrades {
			if _, err := probe(t, addr, cert, edit); err == nil {
				t.Errorf("%s accepted a %s client", name, d)
			}
		}
	}

	// Model links: one server speaks only TLS 1.2, the other only classical groups.
	ca := tlstest.NewCA(t)
	leaf := ca.Leaf(t, "model", false)
	var reached atomic.Int64
	model := func(edit func(*tls.Config)) string {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached.Add(1)
			fmt.Fprint(w, `{"model":"m","choices":[{"message":{"role":"assistant","content":"downgraded answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
		}))
		s.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.Cert}}
		edit(s.TLS)
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.URL + "/v1"
	}
	tls12, classical := model(downgrades["tls 1.2"]), model(downgrades["classical groups"])
	tg := start(t, func(cfg *gwconfig.Config) {
		cfg.PostQuantumTLS = string(tlspolicy.Required)
		cfg.Models[0].BaseURL, cfg.Models[1].BaseURL = tls12, classical
		for i := range cfg.Models[:2] {
			cfg.Models[i].TLS = &gwconfig.ModelTLS{CAFile: ca.CertFile}
		}
	})
	req, err := http.NewRequest("POST", tg.url+"/v1/chat/completions", strings.NewReader(ask))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tg.token("acme", []string{"developer"}, nil))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode < 500 || strings.Contains(string(body), "downgraded answer") {
		t.Fatalf("gateway answered through a downgraded model link: %d %s", resp.StatusCode, body)
	}
	for _, m := range leakMarkers {
		if strings.Contains(string(body), m) {
			t.Errorf("refusal leaks %q: %s", m, body)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("downgraded model servers were reached %d times", n)
	}
}
