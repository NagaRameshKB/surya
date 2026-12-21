#!/usr/bin/env bash
# Builds the three first-party images, refuses any with a fixable HIGH/CRITICAL CVE, pushes them
# multi-arch to $REGISTRY, then signs each digest keylessly and attaches its CycloneDX SBOM as a
# signed attestation. Every SBOM package must name a licence that passes the licence gate
# (scripts/sbom-licenses.sh, scripts/license-audit.sh). Prints `images=<ref@digest ...>`.
# Env: VERSION, REGISTRY (ghcr.io/<owner>), ACTOR, GH_TOKEN. Runs in the release workflow.
set -euo pipefail
reg="$(tr 'A-Z' 'a-z' <<<"${REGISTRY:?}")"
mkdir -p build/release/sbom
echo "${GH_TOKEN:?}" | docker login ghcr.io -u "${ACTOR:?}" --password-stdin >&2
docker buildx create --use --name surya-release >&2 2>/dev/null || docker buildx use surya-release >&2
# syft reads Go module licences from the module cache: fill it first (see make sbom).
go mod download all >&2
# sbom <syft source> <out>: CycloneDX SBOM with licences, refused unless the licence gate passes.
sbom() {
  SYFT_CHECK_FOR_APP_UPDATE=false SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true \
    .bin/syft scan -q "$1" -o "cyclonedx-json=$2" >&2
  scripts/sbom-licenses.sh "$2" >&2
  SBOM="$2" SBOM_INPUT_OUT="build/release/license-input-$(basename "$2")" scripts/license-audit.sh >&2
}
refs=()
for b in surya surya-gw surya-agentgw; do
  ref="$reg/$b"
  # Scan the exact build first (amd64, loaded locally); nothing is pushed if it fails.
  docker buildx build --build-arg BIN="$b" --platform linux/amd64 --load -t "$ref:scan" . >&2
  .bin/trivy image --skip-version-check --quiet --severity HIGH,CRITICAL --ignore-unfixed \
    --exit-code 1 "$ref:scan" >&2
  sbom "docker:$ref:scan" "build/release/$b.scan.cdx.json" # licence check before anything is pushed
  docker buildx build --build-arg BIN="$b" --platform linux/amd64,linux/arm64 \
    --provenance=mode=max -t "$ref:${VERSION:?}" --metadata-file "build/release/$b.meta.json" --push . >&2
  digest=$(jq -r '."containerimage.digest"' "build/release/$b.meta.json")
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "no digest for $b" >&2; exit 1; }
  .bin/cosign sign --yes "$ref@$digest" >&2
  sbom "registry:$ref@$digest" "build/release/sbom/$b.cdx.json"
  .bin/cosign attest --yes --type cyclonedx --predicate "build/release/sbom/$b.cdx.json" "$ref@$digest" >&2
  refs+=("$ref@$digest")
done
echo "images=${refs[*]}"
