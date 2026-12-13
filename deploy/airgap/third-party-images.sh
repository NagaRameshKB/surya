#!/usr/bin/env bash
# Prints every third-party image the single-node deployment runs, fully qualified, by digest.
# The compose file is the one source of truth (Dependabot updates its digests), so the air-gap
# bundle and the daily scan never drift from what is deployed. Fails on any unpinned image.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
compose="${1:-$root/deploy/compose/compose.yaml}"
status=0
while read -r ref; do
  [[ "$ref" == *'${'* ]] && continue # first-party images (SURYA_REGISTRY): added by the release
  if [[ "$ref" != *@sha256:* ]]; then echo "unpinned image: $ref" >&2; status=1; continue; fi
  first="${ref%%/*}"
  if [[ "$ref" != */* ]]; then ref="docker.io/library/$ref"
  elif [[ "$first" != *.* && "$first" != *:* && "$first" != localhost ]]; then ref="docker.io/$ref"; fi
  echo "$ref"
done < <(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' "$compose" | tr -d '"'"'")
exit $status
