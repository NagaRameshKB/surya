package agentgw

import (
	"os"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// The shipped deployment configurations must load (schema + semantic checks), so an install
// from deploy/ never starts from an invalid file.
func TestDeployConfigsLoad(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/compose/config/agentgw.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(raw)
	if err != nil || c.Temporal == nil || c.Temporal.LLMGatewayConfig != "/etc/surya/gateway.yaml" || c.Console == nil {
		t.Fatalf("compose agentgw: %v", err)
	}
	if _, err := gwconfig.Load("../../deploy/compose/config/gateway.yaml"); err != nil {
		t.Fatalf("compose gateway: %v", err)
	}
}

// The Helm chart renders gateway.config and agentgw.config verbatim into its ConfigMap.
func TestHelmValuesConfigsLoad(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/helm/surya/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Gateway struct{ Config map[string]any } `yaml:"gateway"`
		Agentgw struct{ Config map[string]any } `yaml:"agentgw"`
	}
	if err := yaml.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	gw, _ := yaml.Marshal(v.Gateway.Config)
	if _, err := gwconfig.Parse(gw); err != nil {
		t.Fatalf("helm gateway config: %v", err)
	}
	ag, _ := yaml.Marshal(v.Agentgw.Config)
	if c, err := Parse(ag); err != nil || c.Killswitch.Replicas != 3 || c.Console == nil {
		t.Fatalf("helm agentgw config: %v", err)
	}
}

// Every trusted public key a shipped config carries is a placeholder the gateways refuse to
// load, so an install cannot run on a key nobody holds, and a forgotten placeholder (the
// all-zero key is a small-order point) can never verify a forged halt or tool manifest.
func TestShippedTrustKeysArePlaceholders(t *testing.T) {
	files := []string{
		"../../deploy/compose/config/agentgw.yaml", "../../deploy/compose/config/gateway.yaml",
		"../../deploy/agentgw/agentgw.example.yaml", "../../deploy/gateway/gateway.example.yaml",
		"../../deploy/helm/surya/values.yaml",
	}
	n := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, k := range trustKeys(doc) {
			n++
			if _, err := signing.ParsePublicKey(k); err == nil {
				t.Errorf("%s ships a usable trusted key %q", f, k)
			}
		}
	}
	if n < 12 {
		t.Fatalf("found %d shipped trust keys; the walk missed some", n)
	}
}

// trustKeys returns the values of every public_keys / tool_keys / prompt_keys map in a YAML document.
func trustKeys(v any) []string {
	var out []string
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			if m, ok := c.(map[string]any); ok && (k == "public_keys" || k == "tool_keys" || k == "prompt_keys") {
				for _, s := range m {
					if str, ok := s.(string); ok {
						out = append(out, str)
					}
				}
				continue
			}
			out = append(out, trustKeys(c)...)
		}
	case []any:
		for _, c := range x {
			out = append(out, trustKeys(c)...)
		}
	}
	return out
}

// The agent gateway's workflow worker refuses to start without the prompt registry, which
// comes from prompt_keys in the LLM gateway config it loads (temporal.llm_gateway_config).
// Every shipped deployment runs the worker, so every shipped gateway config names prompt_keys.
func TestShippedGatewayConfigsTrustPromptKeys(t *testing.T) {
	for _, f := range []string{"../../deploy/compose/config/gateway.yaml", "../../deploy/gateway/gateway.example.yaml"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			PromptKeys map[string]string `yaml:"prompt_keys"`
		}
		if err := yaml.Unmarshal(raw, &c); err != nil || len(c.PromptKeys) == 0 {
			t.Errorf("%s: no prompt_keys (%v)", f, err)
		}
	}
	raw, err := os.ReadFile("../../deploy/helm/surya/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Gateway struct {
			Config struct {
				PromptKeys map[string]string `yaml:"prompt_keys"`
			}
		} `yaml:"gateway"`
	}
	if err := yaml.Unmarshal(raw, &v); err != nil || len(v.Gateway.Config.PromptKeys) == 0 {
		t.Errorf("helm values: gateway.config has no prompt_keys (%v)", err)
	}
}
