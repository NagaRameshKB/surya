package agentgw

import (
	"os"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// A bind mount nested under a read-only bind mount cannot be created: the runtime has to make
// the mount point inside the read-only directory, and `docker compose up` fails for that
// service. The single-node gateways once mounted ./config read-only at /etc/surya and the
// internal CA and client certificates beneath it, so neither gateway could start.
func TestComposeMountsAreNotNestedUnderReadOnlyMounts(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/compose/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Services map[string]struct {
			Volumes []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Services) == 0 {
		t.Fatal("no services parsed")
	}
	for name, s := range c.Services {
		if bad := nestedUnderReadOnly(s.Volumes); bad != "" {
			t.Errorf("%s: %s", name, bad)
		}
	}
}

func TestNestedUnderReadOnly(t *testing.T) {
	if nestedUnderReadOnly([]string{"./config:/etc/surya:ro", "./pki/ca.crt:/etc/surya/pki/ca.crt:ro"}) == "" {
		t.Fatal("a mount under a read-only mount was accepted")
	}
	if got := nestedUnderReadOnly([]string{
		"./config:/etc/surya", "./pki:/etc/surya/pki:ro",
		"./config/gw.yaml:/etc/surya-x/gw.yaml:ro", "data:/data",
	}); got != "" {
		t.Fatalf("valid mounts refused: %s", got)
	}
}

// nestedUnderReadOnly names the first mount whose target lies inside a read-only mount of the
// same service, or "" when there is none. Short-syntax entries only (what compose.yaml uses).
func nestedUnderReadOnly(volumes []string) string {
	type mount struct {
		target string
		ro     bool
	}
	var ms []mount
	for _, v := range volumes {
		parts := strings.Split(v, ":")
		if len(parts) < 2 {
			continue
		}
		ms = append(ms, mount{target: parts[1], ro: len(parts) > 2 && strings.Contains(parts[2], "ro")})
	}
	for _, outer := range ms {
		if !outer.ro {
			continue
		}
		for _, inner := range ms {
			if strings.HasPrefix(inner.target, strings.TrimSuffix(outer.target, "/")+"/") {
				return inner.target + " is inside read-only mount " + outer.target
			}
		}
	}
	return ""
}

// Every secret a gateway's config names by *_env must reach that gateway's container. The
// agent gateway also loads gateway.yaml (temporal.llm_gateway_config) for its workflow worker,
// so it needs the LLM gateway's KEK and cache key too; without them it never starts.
func TestComposePassesEverySecretTheConfigsName(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/compose/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	needs := map[string][]string{
		"surya-gw":      {"gateway.yaml"},
		"surya-agentgw": {"agentgw.yaml", "gateway.yaml"},
	}
	for svc, files := range needs {
		env := c.Services[svc].Environment
		for _, f := range files {
			for _, name := range envNames(t, "../../deploy/compose/config/"+f) {
				if _, ok := env[name]; !ok {
					t.Errorf("%s loads %s, which reads %s, but compose does not pass it", svc, f, name)
				}
			}
		}
	}
}

// envNames returns the values of every key ending in _env, at any depth of a YAML file.
func envNames(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(any)
	walk = func(n any) {
		switch v := n.(type) {
		case map[string]any:
			for k, x := range v {
				if s, ok := x.(string); ok && strings.HasSuffix(k, "_env") {
					out = append(out, s)
				}
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(doc)
	if len(out) == 0 {
		t.Fatalf("%s names no secrets", path)
	}
	return out
}
