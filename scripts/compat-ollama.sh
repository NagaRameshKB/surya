#!/usr/bin/env bash
# Starts the Ollama image that deploy/compose ships, on loopback, with the small model of the
# compatibility suite (Docker; the local-models job of .github/workflows/compat.yml).
set -euo pipefail
cd "$(dirname "$0")/.."
image=$(sed -n 's/^ *image: \(ollama\/ollama:[^ ]*@sha256:[0-9a-f]*\).*/\1/p' deploy/compose/compose.yaml)
model=$(sed -n '/COMPAT_OLLAMA_URL/,/UpstreamModel/s/.*UpstreamModel: "\([^"]*\)".*/\1/p' test/compat/providers_test.go)
[[ -n "$image" && -n "$model" ]] || { echo "FAIL no pinned Ollama image or model found"; exit 1; }
[[ "${1:-}" != --print ]] || { echo "$image $model"; exit 0; }
docker run -d --name surya-compat-ollama -p 127.0.0.1:11434:11434 "$image" >/dev/null
for _ in $(seq 30); do curl -fsS -o /dev/null http://127.0.0.1:11434/api/version && break; sleep 1; done
docker exec surya-compat-ollama ollama pull "$model" >/dev/null
echo "compat-ollama: $model ready"
