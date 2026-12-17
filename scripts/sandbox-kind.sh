#!/usr/bin/env bash
# Runs the sandbox suite (test/sandbox) against a throw-away kind cluster with gVisor as the
# sandbox RuntimeClass and Cilium for CiliumNetworkPolicy (issue #45). Needs Docker, kubectl
# and the pinned tools (make tools: kind, helm). CI runs it in its own job; locally:
#   make test-sandbox
# Everything is pinned: kind (tools.lock) and its node image by digest, gVisor by SHA-256,
# the Cilium chart by version (its images are pinned by digest inside the chart).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
export PATH="$root/.bin:$PATH"

node_image="kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
gvisor_url="https://storage.googleapis.com/gvisor/releases/release/20261214/x86_64/gvisor.tar.bz2"
gvisor_sha256="b5bd0807826324586e85176de56cecbcd19ef8504fa406f063336c91921c191e"
cilium_chart="oci://quay.io/cilium/charts/cilium"
cilium_version="1.20.5"
cluster="surya-sandbox"
ns="surya-sandbox"

work="$(mktemp -d "${TMPDIR:-/tmp}/surya-sandbox.XXXXXX")"
cleanup() {
  [[ "${KEEP_CLUSTER:-}" == 1 ]] || kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

echo "== gVisor"
curl -fsSL --retry 3 -o "$work/gvisor.tar.bz2" "$gvisor_url"
echo "$gvisor_sha256  $work/gvisor.tar.bz2" | sha256sum -c -
mkdir -p "$work/gvisor"
# runsc looks for its sidecars (gvisor_sentry, gofers) in gvisor-bin/ next to itself.
tar -xjf "$work/gvisor.tar.bz2" -C "$work/gvisor" runsc containerd-shim-runsc-v1 gvisor-bin
chmod -R a+rX "$work/gvisor"

echo "== kind cluster (no default CNI: Cilium provides it)"
cat > "$work/kind.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
nodes:
  - role: control-plane
    extraMounts:
      - {hostPath: $work/gvisor/runsc, containerPath: /usr/local/bin/runsc, readOnly: true}
      - {hostPath: $work/gvisor/containerd-shim-runsc-v1, containerPath: /usr/local/bin/containerd-shim-runsc-v1, readOnly: true}
      - {hostPath: $work/gvisor/gvisor-bin, containerPath: /usr/local/bin/gvisor-bin, readOnly: true}
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]
      runtime_type = "io.containerd.runsc.v1"
YAML
kind create cluster --name "$cluster" --image "$node_image" --config "$work/kind.yaml" --wait 120s
kctx="kind-$cluster"
# kind's node image keeps containerd config version 2 (images/base/files/etc/containerd/config.toml);
# fail now, not at pod start, if the runsc handler did not register.
docker exec "$cluster-control-plane" crictl info | grep -q '"runsc"' \
  || { echo "containerd has no runsc runtime handler" >&2; docker exec "$cluster-control-plane" crictl info >&2; exit 1; }

echo "== Cilium $cilium_version"
helm install cilium "$cilium_chart" --version "$cilium_version" --kube-context "$kctx" -n kube-system \
  --set ipam.mode=kubernetes --set image.pullPolicy=IfNotPresent --set operator.replicas=1 --wait --timeout 10m
kubectl --context "$kctx" -n kube-system rollout status ds/cilium --timeout=5m

echo "== RuntimeClass gvisor, namespace, test service account"
kubectl --context "$kctx" apply -f - <<YAML
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: gvisor}
handler: runsc
---
apiVersion: v1
kind: Namespace
metadata: {name: $ns}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: sandbox-suite, namespace: $ns}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: sandbox-suite, namespace: $ns}
rules:
  - {apiGroups: [""], resources: [pods], verbs: [create, get, list, delete]}
  - {apiGroups: [""], resources: [pods/log, events], verbs: [get, list]}
  - {apiGroups: [cilium.io], resources: [ciliumnetworkpolicies], verbs: [create, list, delete]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: sandbox-suite, namespace: $ns}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: sandbox-suite}
subjects: [{kind: ServiceAccount, name: sandbox-suite, namespace: $ns}]
YAML
kubectl --context "$kctx" -n "$ns" create token sandbox-suite --duration 1h > "$work/token"
kubectl --context "$kctx" config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' \
  | base64 -d > "$work/ca.crt"

echo "== test/sandbox"
SURYA_SANDBOX_API="$(kubectl --context "$kctx" config view --minify -o jsonpath='{.clusters[0].cluster.server}')" \
SURYA_SANDBOX_CA="$work/ca.crt" SURYA_SANDBOX_TOKEN="$work/token" SURYA_SANDBOX_NS="$ns" \
  go test -tags=sandbox -count=1 -v ./test/sandbox/... || {
  echo "== diagnostics" >&2
  kubectl --context "$kctx" -n "$ns" get pods,events -o wide >&2 || true
  kubectl --context "$kctx" -n "$ns" describe pods >&2 || true
  docker exec "$cluster-control-plane" sh -c 'journalctl -u containerd --no-pager | grep -iE "runsc|error" | tail -60' >&2 || true
  exit 1
}
