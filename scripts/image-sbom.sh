#!/usr/bin/env bash
# CycloneDX SBOM of a first-party image, with a licence for every package, refused unless the
# licence gate passes (scripts/sbom-licenses.sh, scripts/license-audit.sh):
#   scripts/image-sbom.sh <syft source> <out.cdx.json>     e.g. docker:surya:local
# Run by CI (make sec-images) and by the release (scripts/release-images.sh), so a dependency that
# the release would refuse already fails its pull request. syft reads Go module licences from the
# module cache: run `go mod download all` first. Messages go to stderr.
set -euo pipefail
src="${1:?usage: image-sbom.sh <syft source> <out>}" out="${2:?usage: image-sbom.sh <syft source> <out>}"
cd "$(dirname "$0")/.."
mkdir -p "$(dirname "$out")"
SYFT_CHECK_FOR_APP_UPDATE=false SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true \
  .bin/syft scan -q "$src" -o "cyclonedx-json=$out" >&2
scripts/sbom-licenses.sh "$out" >&2
# The gate's input is a working file: keep it out of the SBOM directory, which a release attaches.
SBOM="$out" SBOM_INPUT_OUT="build/license-input-$(basename "$out")" scripts/license-audit.sh >&2
