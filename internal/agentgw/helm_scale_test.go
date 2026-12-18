package agentgw

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The rendered Helm chart scales each gateway with an HPA (docs/design/horizontal-scale.md,
// section 4): the Deployment leaves replicas to the HPA, readiness waits for the halt plane
// (/readyz), the pod has time to drain, and the disruption budget holds at any size. A
// minimum below 2 does not render.
func TestHelmRenderedScales(t *testing.T) {
	path := os.Getenv("SURYA_HELM_RENDERED")
	if path == "" {
		t.Skip("SURYA_HELM_RENDERED not set (make check-deploy sets it)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	docs := map[string]map[string]map[string]any{} // kind -> name -> doc
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var d map[string]any
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		kind, _ := d["kind"].(string)
		name, _ := dig(d, "metadata", "name").(string)
		if docs[kind] == nil {
			docs[kind] = map[string]map[string]any{}
		}
		docs[kind][name] = d
	}
	for name, min := range map[string]int{"surya-gw": 2, "surya-agentgw": 3} {
		hpa := docs["HorizontalPodAutoscaler"][name]
		if hpa == nil {
			t.Fatalf("%s: no HorizontalPodAutoscaler", name)
		}
		if dig(hpa, "spec", "minReplicas") != min || dig(hpa, "spec", "scaleTargetRef", "name") != name {
			t.Errorf("%s: HPA %v", name, hpa["spec"])
		}
		if dig(hpa, "spec", "behavior", "scaleDown", "stabilizationWindowSeconds") != 300 {
			t.Errorf("%s: scale-down must wait for streams to drain", name)
		}
		dep := docs["Deployment"][name]
		if _, ok := dig(dep, "spec").(map[string]any)["replicas"]; ok {
			t.Errorf("%s: Deployment sets replicas, so helm upgrade would fight the HPA", name)
		}
		if dig(dep, "spec", "template", "spec", "terminationGracePeriodSeconds") != 45 {
			t.Errorf("%s: no time to drain", name)
		}
		c := dig(dep, "spec", "template", "spec", "containers").([]any)[0].(map[string]any)
		if dig(c, "readinessProbe", "httpGet", "path") != "/readyz" || dig(c, "livenessProbe", "httpGet", "path") != "/healthz" {
			t.Errorf("%s: probes %v %v", name, c["readinessProbe"], c["livenessProbe"])
		}
		if dig(docs["PodDisruptionBudget"][name], "spec", "maxUnavailable") != 1 {
			t.Errorf("%s: PDB must be maxUnavailable: 1", name)
		}
	}
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatal("helm is needed to check the minReplicas guard (make tools)")
	}
	out, err := exec.Command("helm", "template", "surya", "../../deploy/helm/surya", "--kube-version", "1.31.0",
		"--set", "gateway.autoscaling.minReplicas=1").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "minReplicas must be at least 2") {
		t.Fatalf("minReplicas 1 rendered: %v %s", err, out)
	}
}

func dig(m any, keys ...string) any {
	for _, k := range keys {
		mm, ok := m.(map[string]any)
		if !ok {
			return nil
		}
		m = mm[k]
	}
	return m
}
