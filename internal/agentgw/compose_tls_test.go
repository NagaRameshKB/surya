package agentgw

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/tlspolicy"
)

// The single-node deployment runs post_quantum_tls: required in both gateways, which is only
// possible because no model link is plaintext: Ollama binds to loopback and the ollama-tls
// relay terminates TLS 1.3 (hybrid groups, mutual TLS) in its network namespace (issue #45).
func TestComposeModelLinkIsHybridTLS(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/compose/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
			Command     []string          `yaml:"command"`
			NetworkMode string            `yaml:"network_mode"`
			Ports       []string          `yaml:"ports"`
			ReadOnly    bool              `yaml:"read_only"`
			User        string            `yaml:"user"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	ollama, ok := c.Services["ollama"]
	if !ok {
		t.Fatal("no ollama service")
	}
	if h := ollama.Environment["OLLAMA_HOST"]; !tlspolicy.IsLocal(h) || len(ollama.Ports) != 0 {
		t.Errorf("ollama must listen on loopback only and publish nothing: OLLAMA_HOST=%q ports=%v", h, ollama.Ports)
	}
	relay := c.Services["ollama-tls"]
	if relay.NetworkMode != "service:ollama" || !slices.Contains(relay.Command, "tls-relay") ||
		!slices.Contains(relay.Command, "--upstream=127.0.0.1:11434") || !relay.ReadOnly || relay.User != "65532:65532" {
		t.Errorf("ollama-tls must run surya tls-relay, read-only and unprivileged, in Ollama's namespace: %+v", relay)
	}
	if !slices.ContainsFunc(relay.Command, func(a string) bool {
		return a == "--allow-cn=surya-gw,surya-agentgw"
	}) {
		t.Errorf("ollama-tls must allow exactly the two gateways: %v", relay.Command)
	}

	g, err := gwconfig.Load("../../deploy/compose/config/gateway.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if g.PostQuantumTLS != string(tlspolicy.Required) {
		t.Errorf("compose gateway.yaml post_quantum_tls = %q, want required", g.PostQuantumTLS)
	}
	for _, m := range g.Models {
		if !strings.HasPrefix(m.BaseURL, "https://") || m.TLS == nil || m.TLS.CertFile == "" {
			t.Errorf("model %s: %s must be https:// with a tls block and a client certificate", m.Name, m.BaseURL)
		}
	}
	a, err := Load("../../deploy/compose/config/agentgw.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if a.PostQuantumTLS != string(tlspolicy.Required) {
		t.Errorf("compose agentgw.yaml post_quantum_tls = %q, want required", a.PostQuantumTLS)
	}
}
