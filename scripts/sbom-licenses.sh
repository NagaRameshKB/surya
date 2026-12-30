#!/usr/bin/env bash
# Completes and checks the licences in a release image SBOM (CycloneDX JSON, from syft):
#   scripts/sbom-licenses.sh <sbom.cdx.json>
# syft reads Go module licences from the module cache (run `go mod download all` and set
# SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true when scanning). SURYA's own module is not in
# that cache, so it gets the repository's licence here; a module whose zip has no licence file gets
# the reviewed one from supply-chain/license-overrides.json, as in scripts/license-audit.sh. Then
# every package must name a licence: one without fails, so a user's compliance tool never reads the SBOM as "unknown".
set -euo pipefail
sbom="${1:?usage: sbom-licenses.sh <sbom.cdx.json>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
head -3 "$root/LICENSE" | grep -q 'Apache License' && head -3 "$root/LICENSE" | grep -q 'Version 2.0' ||
  { echo "sbom-licenses: LICENSE is not Apache-2.0; update this script" >&2; exit 1; }
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
jq --slurpfile ov "$root/supply-chain/license-overrides.json" '(.components // []) |= map(
      ((.purl // "") | sub("@.*$"; "")) as $base
      | if ((.purl // "") | ascii_downcase | startswith("pkg:golang/github.com/nagarameshkb/surya"))
         and ((.licenses // []) | length == 0)
      then .licenses = [{license: {id: "Apache-2.0"}}]
      elif ((.licenses // []) | length == 0) and $ov[0].overrides[$base] != null
      then .licenses = [{expression: $ov[0].overrides[$base].license}] else . end)' "$sbom" > "$tmp"
cp "$tmp" "$sbom"
missing=$(jq -r '.components[]? | select(.type != "file") | select((.licenses // []) | length == 0)
                 | (.purl // .name)' "$sbom")
total=$(jq '[.components[]? | select(.type != "file")] | length' "$sbom")
if [[ -n "$missing" ]]; then
  echo "sbom-licenses: FAIL $(wc -l <<<"$missing") of $total packages in $sbom have no licence:" >&2
  sed 's/^/  /' <<<"$missing" >&2
  exit 1
fi
echo "sbom-licenses: ok $total packages in $sbom, every one with a licence"
