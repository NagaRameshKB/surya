//go:build chaos

package chaos

import (
	"context"
	"net"
	"net/url"
	"testing"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
	"github.com/NagaRameshKB/surya/internal/tlspolicy/tlstest"
)

// TestModelRelayOutageFailsClosed: the gateway reaches its model only through the TLS relay
// (deploy/compose ollama-tls: surya tls-relay, mutual TLS, hybrid groups, post_quantum_tls:
// required). With the relay down, or its upstream down, calls fail closed: no answer and no
// plaintext fallback to the model server, which is still up (issue #45).
func TestModelRelayOutageFailsClosed(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv, client := ca.Leaf(t, "ollama-tls", false), ca.Leaf(t, "surya-gw", true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayURL := "https://localhost:" + portOf(t, ln.Addr().String()) + "/v1"
	var upstream string
	tg := startGW(t, func(cfg *gwconfig.Config, modelURL string) {
		u, err := url.Parse(modelURL)
		if err != nil {
			t.Fatal(err)
		}
		upstream = u.Host
		cfg.PostQuantumTLS = string(tlspolicy.Required)
		cfg.Models[0].BaseURL = relayURL
		cfg.Models[0].TLS = &gwconfig.ModelTLS{CAFile: ca.CertFile, CertFile: client.CertFile, KeyFile: client.KeyFile}
	})
	r := tlspolicy.Relay{
		Listen: ln.Addr().String(), Upstream: upstream, CertFile: srv.CertFile, KeyFile: srv.KeyFile,
		ClientCAFile: ca.CertFile, AllowedClients: []string{"surya-gw"},
	}
	cfg, err := r.Config()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Serve(ctx, ln, cfg) }()
	if got := tg.chat(); !answered(got) {
		t.Fatalf("baseline through the relay: %d %s", got.status, got.body)
	}
	before := tg.model.attempts.Load()

	// Upstream down behind a running relay: the relay closes the connection, never answers.
	tg.model.down.Store(true)
	if got := tg.chat(); got.status < 500 || answered(got) {
		t.Fatalf("model down behind the relay but the gateway reported %d: %s", got.status, got.body)
	}
	tg.model.down.Store(false)

	// Relay down: the model server is still up on plaintext, and must never be reached.
	stop()
	if err := <-done; err != nil {
		t.Fatalf("relay stopped with %v", err)
	}
	reached := tg.model.attempts.Load()
	for range 3 {
		if got := tg.chat(); got.status < 500 || answered(got) {
			t.Fatalf("relay down but the gateway reported %d: %s", got.status, got.body)
		}
	}
	if n := tg.model.attempts.Load() - reached; n != 0 {
		t.Fatalf("relay down, yet %d requests reached the plaintext model server", n)
	}
	if before == 0 {
		t.Fatal("baseline never reached the model server")
	}
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
