package agentgw

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The rendered Helm chart (make check-deploy writes it and sets SURYA_HELM_RENDERED) must give
// each gateway a valid pod: no mount path twice in one container (Kubernetes refuses the pod),
// and every secret its configs name by *_env. The agent gateway also loads gateway.yaml for
// its workflow worker, so it needs the LLM gateway's KEK and cache key.
func TestHelmRenderedGatewaysStart(t *testing.T) {
	path := os.Getenv("SURYA_HELM_RENDERED")
	if path == "" {
		t.Skip("SURYA_HELM_RENDERED not set (make check-deploy sets it)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	values, err := os.ReadFile("../../deploy/helm/surya/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Gateway struct{ Config map[string]any } `yaml:"gateway"`
		Agentgw struct{ Config map[string]any } `yaml:"agentgw"`
	}
	if err := yaml.Unmarshal(values, &v); err != nil {
		t.Fatal(err)
	}
	gw, ag := envOf(v.Gateway.Config), envOf(v.Agentgw.Config)
	needs := map[string][]string{"surya-gw": gw, "surya-agentgw": append(ag, gw...)}
	seen := map[string]bool{}
	for _, d := range deployments(t, raw) {
		for _, c := range d.Spec.Template.Spec.Containers {
			if issue := checkContainer(c, needs[d.Metadata.Name]); issue != "" {
				t.Errorf("%s/%s: %s", d.Metadata.Name, c.Name, issue)
			}
		}
		seen[d.Metadata.Name] = true
	}
	if !seen["surya-gw"] || !seen["surya-agentgw"] {
		t.Fatalf("rendered chart lacks a gateway deployment: %v", seen)
	}
}

func TestCheckContainer(t *testing.T) {
	c := container{Name: "x"}
	c.Env = []struct{ Name string }{{"A"}}
	c.VolumeMounts = []struct {
		MountPath string `yaml:"mountPath"`
	}{{"/etc/surya/gateway.yaml"}, {"/etc/surya/gateway.yaml"}}
	if checkContainer(c, nil) == "" {
		t.Fatal("duplicate mount path accepted")
	}
	c.VolumeMounts = c.VolumeMounts[:1]
	if checkContainer(c, []string{"B"}) == "" {
		t.Fatal("missing env accepted")
	}
	if got := checkContainer(c, []string{"A"}); got != "" {
		t.Fatalf("valid container refused: %s", got)
	}
}

type container struct {
	Name         string
	Env          []struct{ Name string }
	VolumeMounts []struct {
		MountPath string `yaml:"mountPath"`
	} `yaml:"volumeMounts"`
}

type deployment struct {
	Kind     string
	Metadata struct{ Name string }
	Spec     struct {
		Template struct {
			Spec struct{ Containers []container }
		}
	}
}

func checkContainer(c container, env []string) string {
	mounts := map[string]bool{}
	for _, m := range c.VolumeMounts {
		if mounts[m.MountPath] {
			return "mount path " + m.MountPath + " used twice"
		}
		mounts[m.MountPath] = true
	}
	have := map[string]bool{}
	for _, e := range c.Env {
		have[e.Name] = true
	}
	for _, e := range env {
		if !have[e] {
			return "config reads " + e + " but the pod does not set it"
		}
	}
	return ""
}

func deployments(t *testing.T, raw []byte) []deployment {
	t.Helper()
	var out []deployment
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var d deployment
		err := dec.Decode(&d)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		if d.Kind == "Deployment" {
			out = append(out, d)
		}
	}
}

// envOf returns the values of every key ending in _env in a config map.
func envOf(cfg map[string]any) []string {
	var out []string
	var walk func(any)
	walk = func(n any) {
		switch v := n.(type) {
		case map[string]any:
			for k, x := range v {
				if s, ok := x.(string); ok && len(k) > 4 && k[len(k)-4:] == "_env" {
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
	walk(cfg)
	return out
}
