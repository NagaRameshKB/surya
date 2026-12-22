package tlspolicy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

type relayFixture struct {
	ca, other *tlstest.CA
	addr      string
	cancel    context.CancelFunc
	done      chan error
}

// echoUpstream is a plaintext line-echo server on loopback (stands in for Ollama).
func echoUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func startRelay(t *testing.T, upstream string, edit func(*Relay)) *relayFixture {
	t.Helper()
	f := &relayFixture{ca: tlstest.NewCA(t), other: tlstest.NewCA(t), done: make(chan error, 1)}
	srv := f.ca.Leaf(t, "ollama-tls", false)
	r := Relay{
		Listen: "127.0.0.1:0", Upstream: upstream, CertFile: srv.CertFile, KeyFile: srv.KeyFile,
		ClientCAFile: f.ca.CertFile, AllowedClients: []string{"surya-gw", "surya-agentgw"},
	}
	if edit != nil {
		edit(&r)
	}
	cfg, err := r.Config()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", r.Listen)
	if err != nil {
		t.Fatal(err)
	}
	f.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	go func() { f.done <- r.Serve(ctx, ln, cfg) }()
	t.Cleanup(func() { cancel(); <-f.done })
	return f
}

// dial connects as a client certificate issued by ca with common name cn (no certificate if
// ca is nil) and applies edit to the client config.
func (f *relayFixture) dial(t *testing.T, ca *tlstest.CA, cn string, edit func(*tls.Config)) (*tls.Conn, error) {
	t.Helper()
	pem, err := os.ReadFile(f.ca.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	cfg := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
	if ca != nil {
		cfg.Certificates = []tls.Certificate{ca.Leaf(t, cn, true).Cert}
	}
	if edit != nil {
		edit(cfg)
	}
	c, err := tls.Dial("tcp", f.addr, cfg)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = c.Close() })
	// TLS 1.3 servers report a refused client certificate after the handshake: read once.
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return nil, err
	}
	if line != "ping\n" {
		t.Fatalf("relay returned %q", line)
	}
	return c, nil
}

func TestRelayHandshakes(t *testing.T) {
	f := startRelay(t, echoUpstream(t), nil)
	c, err := f.dial(t, f.ca, "surya-gw", nil)
	if err != nil {
		t.Fatalf("allowed client: %v", err)
	}
	if st := c.ConnectionState(); st.Version != tls.VersionTLS13 || !(Result{Group: st.CurveID}).Hybrid() {
		t.Fatalf("negotiated %x / %v, want TLS 1.3 with a hybrid group", st.Version, st.CurveID)
	}
	for name, edit := range map[string]func(*tls.Config){
		"tls12":     func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
		"classical": func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} },
	} {
		if _, err := f.dial(t, f.ca, "surya-gw", edit); err == nil {
			t.Errorf("%s client accepted", name)
		}
	}
}

func TestRelayRequiresClientCert(t *testing.T) {
	f := startRelay(t, echoUpstream(t), nil)
	if _, err := f.dial(t, nil, "", nil); err == nil {
		t.Error("client without a certificate accepted")
	}
	if _, err := f.dial(t, f.ca, "temporal", nil); err == nil {
		t.Error("client certificate with a name outside AllowedClients accepted")
	}
	if _, err := f.dial(t, f.other, "surya-gw", nil); err == nil {
		t.Error("client certificate from another CA accepted")
	}
	if _, err := f.dial(t, f.ca, "surya-agentgw", nil); err != nil {
		t.Errorf("second allowed client refused: %v", err)
	}
}

func TestRelayRefusesNonLoopbackUpstream(t *testing.T) {
	ok := Relay{
		Listen: ":11443", Upstream: "127.0.0.1:11434", CertFile: "c", KeyFile: "k",
		ClientCAFile: "ca", AllowedClients: []string{"surya-gw"},
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid relay refused: %v", err)
	}
	for _, up := range []string{"ollama:11434", "10.0.0.5:11434", "127.0.0.1", "/run/ollama.sock", ":11434", "example.com:80"} {
		r := ok
		r.Upstream = up
		if err := r.Validate(); !errors.Is(err, ErrUpstreamNotLocal) {
			t.Errorf("upstream %q: %v, want ErrUpstreamNotLocal", up, err)
		}
	}
	for name, edit := range map[string]func(*Relay){
		"no listen":       func(r *Relay) { r.Listen = "" },
		"no cert":         func(r *Relay) { r.CertFile = "" },
		"no client CA":    func(r *Relay) { r.ClientCAFile = "" },
		"no clients":      func(r *Relay) { r.AllowedClients = nil },
		"empty client cn": func(r *Relay) { r.AllowedClients = []string{""} },
	} {
		r := ok
		edit(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := r.Config(); err == nil {
			t.Errorf("%s: Config accepted", name)
		}
	}
	if _, err := ok.Config(); err == nil {
		t.Error("Config with missing files accepted")
	}
}

func TestRelayUpstreamDownFailsClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := ln.Addr().String()
	_ = ln.Close()
	f := startRelay(t, down, nil)
	if _, err := f.dial(t, f.ca, "surya-gw", nil); err == nil {
		t.Fatal("relay answered with its upstream down")
	}
}

func TestRelayConnectionLimitAndIdle(t *testing.T) {
	f := startRelay(t, echoUpstream(t), func(r *Relay) { r.MaxConns = 1; r.IdleTimeout = 300 * time.Millisecond })
	c, err := f.dial(t, f.ca, "surya-gw", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.dial(t, f.ca, "surya-gw", nil); err == nil {
		t.Error("second connection accepted over MaxConns 1")
	}
	// The first connection goes idle and is closed by the relay.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("idle connection still open")
	}
	// Its slot is free again. The relay closes the connection first and frees the slot a moment
	// later, so a redial in between is still refused: wait for the slot, not for the close.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err = f.dial(t, f.ca, "surya-gw", nil); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Errorf("slot not released after idle close: %v", err)
	}
}

func TestRelayRunStopsWithContext(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := ca.Leaf(t, "ollama-tls", false)
	r := Relay{
		Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1", CertFile: srv.CertFile, KeyFile: srv.KeyFile,
		ClientCAFile: ca.CertFile, AllowedClients: []string{"surya-gw"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	bad := r
	bad.Upstream = "ollama:11434"
	if err := bad.Run(context.Background()); !errors.Is(err, ErrUpstreamNotLocal) {
		t.Fatalf("Run with remote upstream: %v", err)
	}
}
