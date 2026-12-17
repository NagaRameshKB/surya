package sandbox

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/NagaRameshKB/surya/internal/secrets"
)

// Labels and annotations on every sandbox object.
const (
	LabelTask      = "surya.dev/task"
	LabelTenant    = "surya.dev/tenant"
	LabelEnv       = "surya.dev/environment"
	AnnotDeadline  = "surya.dev/deadline"
	AnnotTool      = "surya.dev/tool"
	defaultRuntime = "gvisor"
)

// ErrSpec is returned for any input that would weaken the sandbox.
var ErrSpec = errors.New("sandbox: invalid sandbox request")

var (
	digestRE = regexp.MustCompile(`^[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}$`)
	taskRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$`)
	hostRE   = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Request describes one sandboxed tool execution.
type Request struct {
	TaskID        string
	TenantID      string
	EnvironmentID string
	Tool          string
	Image         string   // must be pinned by digest
	Runtime       string   // "gvisor" (default) or "kata"
	Command       []string // entrypoint arguments
	EgressAllow   []string // host:port pairs from the signed tool manifest
	LeaseTTL      time.Duration
	Now           time.Time
}

// Spec is the generated pair of manifests.
type Spec struct {
	Pod           map[string]any
	NetworkPolicy map[string]any
	Deadline      time.Time
}

type hostPort struct {
	host string
	port int
}

func parseEgress(in []string) ([]hostPort, error) {
	out := make([]hostPort, 0, len(in))
	for _, e := range in {
		h, p, err := net.SplitHostPort(e)
		n, perr := strconv.Atoi(p)
		if err != nil || perr != nil || n < 1 || n > 65535 || !hostRE.MatchString(h) || net.ParseIP(h) != nil {
			return nil, fmt.Errorf("%w: egress %q must be dns-name:port", ErrSpec, e)
		}
		out = append(out, hostPort{h, n})
	}
	return out, nil
}

// Build validates r and returns the sandbox manifests.
func Build(r Request) (Spec, error) {
	if !taskRE.MatchString(r.TaskID) || r.TenantID == "" || r.EnvironmentID == "" || r.Tool == "" {
		return Spec{}, fmt.Errorf("%w: task, tenant, environment and tool are required", ErrSpec)
	}
	if !digestRE.MatchString(r.Image) {
		return Spec{}, fmt.Errorf("%w: image must be pinned by sha256 digest", ErrSpec)
	}
	rt := r.Runtime
	if rt == "" {
		rt = defaultRuntime
	}
	if rt != "gvisor" && rt != "kata" {
		return Spec{}, fmt.Errorf("%w: runtime %q is not an isolating runtime", ErrSpec, rt)
	}
	egress, err := parseEgress(r.EgressAllow)
	if err != nil {
		return Spec{}, err
	}
	ttl := secrets.ClampTTL(r.LeaseTTL)
	deadline := r.Now.Add(ttl).UTC()
	name := "sbx-" + r.TaskID
	labels := map[string]any{LabelTask: r.TaskID, LabelTenant: r.TenantID, LabelEnv: r.EnvironmentID}
	annots := map[string]any{AnnotDeadline: deadline.Format(time.RFC3339), AnnotTool: r.Tool}
	meta := map[string]any{"name": name, "labels": labels, "annotations": annots}
	pod := map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": meta,
		"spec": map[string]any{
			"runtimeClassName":             rt,
			"restartPolicy":                "Never",
			"activeDeadlineSeconds":        int64(ttl / time.Second),
			"automountServiceAccountToken": false,
			"enableServiceLinks":           false,
			"hostNetwork":                  false, "hostPID": false, "hostIPC": false,
			"securityContext": map[string]any{
				"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
				"seccompProfile": map[string]any{"type": "RuntimeDefault"},
			},
			"containers": []any{map[string]any{
				"name": "tool", "image": r.Image, "imagePullPolicy": "IfNotPresent", "args": r.Command,
				"securityContext": map[string]any{
					"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "privileged": false,
					"capabilities": map[string]any{"drop": []any{"ALL"}},
				},
				"resources": map[string]any{
					"requests": map[string]any{"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "64Mi"},
					"limits":   map[string]any{"cpu": "1", "memory": "512Mi", "ephemeral-storage": "256Mi"},
				},
				"volumeMounts": []any{map[string]any{"name": "scratch", "mountPath": "/tmp"}},
			}},
			// Only an in-memory scratch volume: no hostPath, no secrets, no projected tokens.
			"volumes": []any{map[string]any{"name": "scratch", "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": "64Mi"}}},
		},
	}
	return Spec{Pod: pod, NetworkPolicy: networkPolicy(name, labels, annots, egress), Deadline: deadline}, nil
}

// networkPolicy selects only this sandbox and turns on default deny in both directions
// (enableDefaultDeny, Cilium >= 1.15; the empty ingress rule denies all ingress on older
// versions too). Egress is DNS to kube-dns for the allowed names, then the allowed FQDNs.
// The policy carries the pod's deadline annotation, so the reaper keeps it as long as the pod.
func networkPolicy(name string, labels, annots map[string]any, egress []hostPort) map[string]any {
	rules := []any{map[string]any{
		"toEndpoints": []any{map[string]any{"matchLabels": map[string]any{
			"k8s:io.kubernetes.pod.namespace": "kube-system", "k8s-app": "kube-dns",
		}}},
		"toPorts": []any{map[string]any{
			"ports": []any{map[string]any{"port": "53", "protocol": "ANY"}},
			"rules": map[string]any{"dns": dnsRules(egress)},
		}},
	}}
	for _, e := range egress {
		rules = append(rules, map[string]any{
			"toFQDNs": []any{map[string]any{"matchName": e.host}},
			"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": strconv.Itoa(e.port), "protocol": "TCP"}}}},
		})
	}
	return map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": name, "labels": labels, "annotations": annots},
		"spec": map[string]any{
			"endpointSelector":  map[string]any{"matchLabels": map[string]any{LabelTask: labels[LabelTask]}},
			"enableDefaultDeny": map[string]any{"egress": true, "ingress": true},
			"ingress":           []any{map[string]any{}},
			"egress":            rules,
		},
	}
}

// dnsRules lets the sandbox resolve only its allowed names (no DNS tunnelling elsewhere).
func dnsRules(egress []hostPort) []any {
	out := []any{}
	seen := map[string]bool{}
	for _, e := range egress {
		if !seen[e.host] {
			seen[e.host] = true
			out = append(out, map[string]any{"matchName": strings.ToLower(e.host)})
		}
	}
	return out
}
