#!/usr/bin/env bash
# Starts vLLM's own CPU image on loopback, with the small model of the compatibility suite
# (Docker; the vllm job of .github/workflows/compat.yml). No GPU: 8 to 12 GB of memory and 13 GB
# of disk. The weights come from Docker Hub's model registry by digest, and every file is checked
# against the manifest, so a changed model fails here instead of changing the results.
#
#   scripts/compat-vllm.sh [--print]     COMPAT_VLLM_MODEL_DIR keeps the weights between runs
set -euo pipefail
cd "$(dirname "$0")/.."
image=$(sed -n 's/^FROM \(vllm\/vllm-openai-cpu:[^ ]*@sha256:[0-9a-f]*\)$/\1/p' test/compat/servers/vllm/Dockerfile)
model=$(sed -n '/COMPAT_VLLM_URL/,/UpstreamModel/s/.*UpstreamModel: "\([^"]*\)".*/\1/p' test/compat/providers_test.go)
repo=ai/qwen3 # published by Docker from Qwen/Qwen3-1.7B (Apache-2.0), tag 1.7b-safetensors
manifest=sha256:d1bddea4486018cfd84bc5914f301c1df5d27fd2d7738bf8da143db1aa590ee2
# Without AVX-512, oneDNN has no bfloat16 kernels and vLLM falls back to code that takes over 15
# minutes to start; float32 is fast on every CPU but takes twice the memory. GitHub has both kinds.
dtype=float32
! grep -qw avx512f "${COMPAT_CPUINFO:-/proc/cpuinfo}" || dtype=bfloat16
[[ -n "$image" && -n "$model" ]] || { echo "FAIL no pinned vLLM image or model found"; exit 1; }
[[ "${1:-}" != --print ]] || { echo "$image $model $repo@$manifest $dtype"; exit 0; }

dir=${COMPAT_VLLM_MODEL_DIR:-$(mktemp -d)}
mkdir -p "$dir"
get() { # path, output file
  curl -fsSL --retry 3 -H "Authorization: Bearer $token" \
    -H 'Accept: application/vnd.oci.image.manifest.v1+json' "https://registry-1.docker.io/v2/$repo/$1" -o "$2"
}
check() { echo "${1#sha256:}  $2" | sha256sum --check --status - 2>/dev/null; }
login() {
  token=$(curl -fsS "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$repo:pull" | jq -r .token)
}
login
get "manifests/$manifest" "$dir/.manifest"
check "$manifest" "$dir/.manifest" || { echo "FAIL the model manifest does not match its digest"; exit 1; }
while read -r digest file; do
  [[ "$file" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "FAIL unexpected file name in the model manifest"; exit 1; }
  check "$digest" "$dir/$file" && continue
  login # a token lives five minutes
  get "blobs/$digest" "$dir/$file"
  check "$digest" "$dir/$file" || { echo "FAIL $file does not match its digest"; exit 1; }
done < <(jq -r '.layers[] | .digest + " " + .annotations["org.cncf.model.filepath"]' "$dir/.manifest")
chmod -R a+rX "$dir"

docker run -d --name surya-compat-vllm -p 127.0.0.1:8000:8000 --shm-size 1g \
  --user 65534:65534 -e HOME=/tmp --cap-drop ALL --security-opt no-new-privileges -v "$dir:/model:ro" \
  -e HF_HUB_OFFLINE=1 -e VLLM_NO_USAGE_STATS=1 -e DO_NOT_TRACK=1 "$image" \
  --model /model --served-model-name "$model" --dtype "$dtype" --max-model-len 4096 \
  --kv-cache-memory-bytes 1G --max-num-seqs 4 \
  --enable-auto-tool-choice --tool-call-parser hermes --reasoning-parser qwen3 >/dev/null
for _ in $(seq 180); do # 2 to 4 minutes
  if curl -fsS -o /dev/null http://127.0.0.1:8000/health 2>/dev/null; then
    echo "compat-vllm: $model ready"
    exit 0
  fi
  [[ "$(docker inspect -f '{{.State.Running}}' surya-compat-vllm)" == true ]] || break
  sleep 5
done
docker logs --tail 60 surya-compat-vllm
echo "FAIL vLLM did not start"
exit 1
