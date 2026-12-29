package agentgw

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/NagaRameshKB/surya/internal/llmgw/gwconfig"
	"github.com/NagaRameshKB/surya/internal/registry/signing"
)

// The quick start's config templates load once `surya dev init` fills in development keys,
// and those keys are refused by the production key parser (docs/design/quickstart.md).
func TestQuickstartConfigsLoad(t *testing.T) {
	halt, err := signing.GenerateDevKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := signing.GenerateDevKey(signing.HybridMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	keys := strings.NewReplacer("@HALT_PUBLIC_KEY@", halt.Public().String(), "@RELEASE_PUBLIC_KEY@", rel.Public().String())
	render := func(name string) []byte {
		raw, err := os.ReadFile("../../deploy/quickstart/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(keys.Replace(string(raw)))
	}
	c, err := Parse(render("agentgw.yaml"))
	if err != nil {
		t.Fatalf("quick-start agentgw: %v", err)
	}
	if c.OIDC.ClaimsFromGroups == nil || c.A2A == nil || c.Console == nil || c.OIDC.LaunchAudience != "surya-launch" {
		t.Fatal("quick-start agentgw lost its group mapping, A2A block, console or launch audience")
	}
	certs := c.CertFiles()
	for _, want := range []string{"/etc/surya/tls/tls.crt", "/etc/surya/pki/client/tls.crt", "/etc/surya/pki/ca.crt"} {
		if !slices.Contains(certs, want) {
			t.Errorf("CertFiles %v lacks %s: -development would not cover it", certs, want)
		}
	}
	if _, err := (signing.Parser{}).Keyring(c.ToolKeys); !errors.Is(err, signing.ErrDevelopmentKey) {
		t.Fatalf("production parser on quick-start tool keys: %v, want ErrDevelopmentKey", err)
	}
	if _, err := (signing.Parser{AllowDevelopment: true}).Keyring(c.ToolKeys); err != nil {
		t.Fatalf("development parser: %v", err)
	}
	if _, err := gwconfig.Parse(render("gateway.yaml")); err != nil {
		t.Fatalf("quick-start gateway: %v", err)
	}
}

// Every port the quick start publishes is bound to loopback: nothing it runs is reachable
// from another machine.
func TestQuickstartPortsLoopbackOnly(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/compose/compose.quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Services map[string]struct {
			Ports yaml.Node `yaml:"ports"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, s := range c.Services {
		for _, p := range s.Ports.Content {
			n++
			if !strings.HasPrefix(p.Value, "127.0.0.1:") {
				t.Errorf("%s publishes %q beyond loopback", name, p.Value)
			}
		}
	}
	if n < 3 { // surya-gw, surya-agentgw, dex
		t.Fatalf("parsed %d published ports, want the gateways' and Dex's", n)
	}
}

// Dex, surya-demo and -development belong to the quick start only: never to the production
// Compose file, the Helm chart, the air-gap bundle or the image list it is built from.
func TestQuickstartAbsentFromProduction(t *testing.T) {
	quick := regexp.MustCompile(`(?i)\bdex\b|dexidp|surya-demo|-development\b|claims_from_groups`)
	var files []string
	for _, glob := range []string{
		"../../deploy/compose/compose.yaml", "../../deploy/compose/config/*",
		"../../deploy/airgap/*", "../../deploy/gateway/*", "../../deploy/agentgw/*",
	} {
		m, _ := filepath.Glob(glob)
		files = append(files, m...)
	}
	_ = filepath.WalkDir("../../deploy/helm", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	if len(files) < 10 {
		t.Fatalf("found only %d deployment files", len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- repository files
		if err != nil {
			t.Fatal(err)
		}
		if m := quick.Find(raw); m != nil {
			t.Errorf("%s mentions quick-start-only %q", f, m)
		}
	}
	if p := os.Getenv("SURYA_HELM_RENDERED"); p != "" {
		raw, err := os.ReadFile(p) // #nosec G304 -- make check-deploy output
		if err != nil {
			t.Fatal(err)
		}
		if m := quick.Find(raw); m != nil {
			t.Errorf("rendered Helm chart mentions quick-start-only %q", m)
		}
	}
	out, err := exec.Command("../../deploy/airgap/third-party-images.sh").Output()
	if err != nil {
		t.Fatalf("third-party-images.sh: %v", err)
	}
	if m := quick.Find(out); m != nil {
		t.Errorf("air-gap image list includes %q", m)
	}
	overlay, err := os.ReadFile("../../deploy/compose/compose.quickstart.yaml")
	if err != nil || !quick.Match(overlay) {
		t.Fatalf("the overlay itself no longer matches the quick-start pattern (%v): update this test", err)
	}
}
