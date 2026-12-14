#!/usr/bin/env bash
# Builds an offline install bundle for an air-gapped site (docs/runbooks/airgap.md):
#   bin/          static surya, surya-gw, surya-agentgw (linux/amd64, linux/arm64)
#   images/       every image as an OCI archive, by digest (skopeo)
#   chart/        the packaged Helm chart
#   compose/      the single-node compose file and configs
#   src/          source + vendored Go modules (rebuild offline; console build is committed)
#   vulndb/       Go vulnerability DB and Trivy DB mirrors for offline scanning
#   sbom/         CycloneDX + SPDX SBOMs
#   SHA256SUMS    over everything above (+ SHA256SUMS.sig with cosign, when a key is given)
# Usage: bundle.sh <out-dir> [--no-images] [--no-vulndb]
#   SURYA_IMAGES   space-separated first-party image refs by digest (required with images)
#   COSIGN_KEY     cosign private key reference to sign SHA256SUMS (optional), or
#   COSIGN_KEYLESS=1  keyless Sigstore signature (CI OIDC identity) -> SHA256SUMS.sigstore.json
#   SURYA_CHART    chart directory to package (the release passes one with image digests set)
# A part left out with --no-* is recorded in MANIFEST as missing; verify.sh refuses such a
# bundle unless told to accept it, so an incomplete bundle cannot pass for a complete one.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
out="${1:?usage: bundle.sh <out-dir> [--no-images] [--no-vulndb]}"
shift
images=1 vulndb=1
for a in "$@"; do
  case "$a" in
    --no-images) images=0 ;;
    --no-vulndb) vulndb=0 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done
[[ -e "$out" ]] && { echo "$out exists; refusing to overwrite" >&2; exit 2; }
mkdir -p "$out"/{bin,chart,compose,src,sbom}
out="$(cd "$out" && pwd)"
cd "$root"
missing=()

echo "== binaries"
for arch in amd64 arm64; do
  for b in surya surya-gw surya-agentgw; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -tags timetzdata -ldflags="-s -w -buildid=" \
      -o "$out/bin/$b-linux-$arch" "./cmd/$b"
  done
done

echo "== chart and compose"
.bin/helm package "${SURYA_CHART:-deploy/helm/surya}" -d "$out/chart" >/dev/null
cp -r deploy/compose/. "$out/compose/"

echo "== source and vendored modules"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git archive --format=tar HEAD | tar -x -C "$tmp"
(cd "$tmp" && go mod vendor)
tar -C "$tmp" --sort=name --owner=0 --group=0 --numeric-owner --mtime='@0' -czf "$out/src/surya-src-vendored.tar.gz" .

echo "== SBOMs"
make -s sbom >/dev/null
cp build/sbom/*.json "$out/sbom/"

if (( images )); then
  echo "== images"
  command -v skopeo >/dev/null || { echo "skopeo is required for images (or pass --no-images)" >&2; exit 1; }
  [[ -n "${SURYA_IMAGES:-}" ]] || { echo "SURYA_IMAGES (first-party refs by digest) is required" >&2; exit 1; }
  mkdir -p "$out/images"
  refs=$(deploy/airgap/third-party-images.sh; tr ' ' '\n' <<<"$SURYA_IMAGES")
  while read -r ref; do
    [[ -z "$ref" ]] && continue
    [[ "$ref" == *@sha256:* ]] || { echo "image $ref is not pinned by digest" >&2; exit 1; }
    name="$(sed 's|.*/||; s|[:@]|_|g' <<<"${ref%@*}")"
    skopeo copy --all --preserve-digests "docker://$(deploy/airgap/digest-ref.sh "$ref")" \
      "oci-archive:$out/images/$name.oci.tar"
    echo "$ref" >> "$out/images/index.txt"
  done <<<"$refs"
else
  missing+=(images)
fi

if (( vulndb )); then
  echo "== vulnerability databases"
  mkdir -p "$out/vulndb"
  curl -fsSL https://vuln.go.dev/vulndb.zip -o "$out/vulndb/govulndb.zip"
  .bin/trivy image --download-db-only --cache-dir "$out/vulndb/trivy" --skip-version-check --quiet
else
  missing+=(vulndb)
fi

{
  echo "bundle-format: surya-airgap/1"
  echo "commit: $(git rev-parse HEAD)"
  echo "created: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "missing: ${missing[*]:-none}"
} > "$out/MANIFEST"

(cd "$out" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig ! -name SHA256SUMS.sigstore.json -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
cosign="$(command -v cosign || echo .bin/cosign)"
if [[ -n "${COSIGN_KEY:-}" ]]; then
  "$cosign" sign-blob --yes --key "$COSIGN_KEY" --output-signature "$out/SHA256SUMS.sig" "$out/SHA256SUMS"
elif [[ "${COSIGN_KEYLESS:-}" == 1 ]]; then
  "$cosign" sign-blob --yes --bundle "$out/SHA256SUMS.sigstore.json" "$out/SHA256SUMS"
fi
echo "bundle: $out ($(wc -l < "$out/SHA256SUMS") files; missing: ${missing[*]:-none})"
