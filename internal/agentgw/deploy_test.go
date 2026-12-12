package agentgw

import (
	"os"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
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
