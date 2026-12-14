#!/usr/bin/env bash
# Writes the GitHub release notes for $VERSION to stdout: the hand-written notes in
# docs/releases/$VERSION.md when they exist (required for a minor or major release; a patch
# release may go without), then the images, air-gap and install lines.
# Env: VERSION (vX.Y.Z), REPO (owner/name), IMAGES (ref@digest ...).
set -euo pipefail
v="${VERSION:?}" repo="${REPO:?}"
read -r -a imgs <<<"${IMAGES:?}"
notes="docs/releases/$v.md"
if [[ -f "$notes" ]]; then
  cat "$notes"
  echo
  echo "---"
  echo
elif [[ "$v" =~ \.0$ ]]; then
  echo "release-notes: $notes is missing (required for a .0 release)" >&2
  exit 1
fi
echo "Images (sign: keyless, this workflow; SBOM attested):"
for r in "${imgs[@]}"; do echo "- \`$r\`"; done
echo
echo "Air-gap: \`cat surya-airgap-$v.tar.part-* | tar -x\`, then \`deploy/airgap/verify.sh surya-airgap-$v --cosign-identity '^https://github.com/$repo/.github/workflows/release.yml@refs/'\`."
echo "Install or upgrade: docs/runbooks/upgrade.md. Patching policy: docs/runbooks/patching.md."
