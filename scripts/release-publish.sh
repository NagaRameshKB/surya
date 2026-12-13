#!/usr/bin/env bash
# Packages the Helm chart with the release's image digests, builds and keylessly signs the
# air-gap bundle (split into parts under GitHub's 2 GiB asset limit), and creates the GitHub
# release at $SHA. Env: VERSION, IMAGES (ref@digest ...), REPO, SHA, GH_TOKEN.
set -euo pipefail
v="${VERSION:?}" rel=build/release
read -r -a imgs <<<"${IMAGES:?}"
reg="${imgs[0]%/*}"
mkdir -p "$rel/chart"
rm -rf "$rel/chart/surya" && cp -r deploy/helm/surya "$rel/chart/surya"
digests=""
for r in "${imgs[@]}"; do n="${r##*/}"; digests+="${n%@*}: ${r#*@}, "; done
values="$rel/chart/surya/values.yaml"
sed -i "s#^  registry: .*#  registry: $reg#; s#^  tag: .*#  tag: \"${v#v}\"#; s#^  digest: {}.*#  digest: {${digests%, }}#" "$values"
grep -q "^  digest: {surya: sha256:" "$values" || { echo "digests not set in the chart" >&2; exit 1; }
.bin/helm lint --strict "$rel/chart/surya" >/dev/null
.bin/helm package "$rel/chart/surya" --version "${v#v}" --app-version "${v#v}" -d "$rel" >/dev/null

# Air-gap bundle: every image by digest, the chart above, keyless signature over SHA256SUMS.
SURYA_IMAGES="${IMAGES}" SURYA_CHART="$rel/chart/surya" COSIGN_KEYLESS=1 \
  deploy/airgap/bundle.sh "$rel/surya-airgap-$v"
deploy/airgap/verify.sh "$rel/surya-airgap-$v" \
  --cosign-identity "^https://github.com/$REPO/.github/workflows/release.yml@refs/"
tar -C "$rel" -cf - "surya-airgap-$v" | split -b 1900M -d - "$rel/surya-airgap-$v.tar.part-"
rm -rf "${rel:?}/surya-airgap-$v"
(cd "$rel" && sha256sum surya-*.tgz surya-airgap-*.tar.part-* sbom/*.json > "release-$v.SHA256SUMS")

{
  echo "Images (sign: keyless, this workflow; SBOM attested):"
  for r in "${imgs[@]}"; do echo "- \`$r\`"; done
  echo
  echo "Air-gap: \`cat surya-airgap-$v.tar.part-* | tar -x\`, then \`deploy/airgap/verify.sh surya-airgap-$v --cosign-identity '^https://github.com/$REPO/.github/workflows/release.yml@refs/'\`."
  echo "Install or upgrade: docs/runbooks/upgrade.md. Patching policy: docs/runbooks/patching.md."
} > "$rel/notes.md"
gh release create "$v" --repo "$REPO" --target "$SHA" --title "SURYA $v" --notes-file "$rel/notes.md" \
  --generate-notes "$rel"/surya-*.tgz "$rel"/surya-airgap-"$v".tar.part-* "$rel"/sbom/*.json "$rel/release-$v.SHA256SUMS"
