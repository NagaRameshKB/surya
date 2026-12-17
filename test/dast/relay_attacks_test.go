//go:build dast

package dast

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/tlspolicy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

// TestModelRelayAttacks attacks the Compose model relay (surya tls-relay in front of Ollama,
// issue #45) from the models network: plaintext, downgrade, missing or foreign client
// certificates, a self-signed certificate with an allowed name, a stalled handshake and a
// connection flood. None of them may reach the model server.
func TestModelRelayAttacks(t *testing.T) {
	var calls atomic.Int64
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, "model")
	}))
	t.Cleanup(model.Close)
	ca, foreign := tlstest.NewCA(t), tlstest.NewCA(t)
	srv := ca.Leaf(t, "ollama-tls", false)
	r := tlspolicy.Relay{
		Listen: "127.0.0.1:0", Upstream: model.Listener.Addr().String(), CertFile: srv.CertFile,
		KeyFile: srv.KeyFile, ClientCAFile: ca.CertFile, AllowedClients: []string{"surya-gw", "surya-agentgw"},
		MaxConns: 4, HandshakeTimeout: 300 * time.Millisecond,
	}
	cfg, err := r.Config()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", r.Listen)
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln, cfg) }()
	t.Cleanup(func() { cancel(); <-done })

	pem, err := os.ReadFile(ca.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	get := func(certs []tls.Certificate, edit func(*tls.Config)) error {
		c := &tls.Config{RootCAs: roots, ServerName: "localhost", Certificates: certs, MinVersion: tls.VersionTLS12}
		if edit != nil {
			edit(c)
		}
		tr := &http.Transport{TLSClientConfig: c}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get("https://" + addr + "/v1/models")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.ReadAll(resp.Body)
		return err
	}
	gw := []tls.Certificate{ca.Leaf(t, "surya-gw", true).Cert}
	if err := get(gw, nil); err != nil || calls.Load() != 1 {
		t.Fatalf("baseline: %v, %d calls", err, calls.Load())
	}

	selfSigned := tlstest.Issue(t) // CN surya-test, not from the CA
	attacks := map[string]func() error{
		"plaintext http": func() error {
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/v1/models")
			if err == nil {
				resp.Body.Close()
			}
			return err
		},
		"tls 1.2": func() error { return get(gw, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }) },
		"classical groups": func() error {
			return get(gw, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} })
		},
		"no client cert":        func() error { return get(nil, nil) },
		"other service cert":    func() error { return get([]tls.Certificate{ca.Leaf(t, "temporal", true).Cert}, nil) },
		"server cert as client": func() error { return get([]tls.Certificate{srv.Cert}, nil) },
		"foreign CA cert":       func() error { return get([]tls.Certificate{foreign.Leaf(t, "surya-gw", true).Cert}, nil) },
		"self-signed cert":      func() error { return get([]tls.Certificate{selfSigned.Cert}, nil) },
	}
	for name, attack := range attacks {
		if err := attack(); err == nil {
			t.Errorf("%s: answered", name)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("attacks reached the model server %d times", n-1)
	}

	// A stalled handshake is cut off, and a flood beyond MaxConns is refused; neither holds the
	// relay: a legitimate client still gets through afterwards.
	var held []net.Conn
	for range 8 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	for _, c := range held {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
			t.Fatalf("stalled connection not closed by the relay: %v", err)
		}
		_ = c.Close()
	}
	if err := get(gw, nil); err != nil || calls.Load() != 2 {
		t.Fatalf("legitimate client after the flood: %v, %d calls", err, calls.Load())
	}
}
