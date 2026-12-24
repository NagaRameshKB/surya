//go:build compat

package compat

import (
	"os/exec"
	"strings"
	"testing"
)

// TestSelfCheckLocalModels: each start script loads exactly the model that its row asks for. The
// scripts read the name from providers_test.go, where the rows' names are alike.
func TestSelfCheckLocalModels(t *testing.T) {
	scripts := map[string]string{"ollama": "../../scripts/compat-ollama.sh", "vllm": "../../scripts/compat-vllm.sh"}
	for _, p := range providers {
		script, ok := scripts[p.group()]
		if !ok {
			continue
		}
		delete(scripts, p.group())
		out, err := exec.Command(script, "--print").Output()
		if err != nil {
			t.Fatalf("%s: %v", script, err)
		}
		// "<image> <model> [<weights>]" on one line
		if f := strings.Fields(string(out)); len(f) < 2 || f[1] != p.Model.UpstreamModel || strings.Count(string(out), "\n") != 1 {
			t.Errorf("%s would load %q, want the model %s", script, out, p.Model.UpstreamModel)
		}
	}
	if len(scripts) > 0 {
		t.Errorf("no provider for %v", scripts)
	}
}
