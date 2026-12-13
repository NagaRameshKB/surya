#!/usr/bin/env bash
# Verifies an air-gap bundle on the offline side before anything is loaded from it.
# Usage: verify.sh <bundle-dir> [--allow-missing] [--cosign-pub <key.pub>]
# Fails on any checksum mismatch, any file not listed in SHA256SUMS, a missing part (unless
# --allow-missing), or a bad signature when a public key is given.
set -euo pipefail
dir="${1:?usage: verify.sh <bundle-dir> [--allow-missing] [--cosign-pub <key.pub>]}"
shift
allow=0 pub=""
while (( $# )); do
  case "$1" in
    --allow-missing) allow=1 ;;
    --cosign-pub) pub="${2:?}"; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
cd "$dir"
[[ -f SHA256SUMS && -f MANIFEST ]] || { echo "FAIL not a bundle (SHA256SUMS/MANIFEST missing)"; exit 1; }
grep -q '^bundle-format: surya-airgap/1$' MANIFEST || { echo "FAIL unknown bundle format"; exit 1; }
if [[ -n "$pub" ]]; then
  cosign verify-blob --key "$pub" --signature SHA256SUMS.sig SHA256SUMS || { echo "FAIL signature"; exit 1; }
fi
sha256sum --quiet --strict -c SHA256SUMS || { echo "FAIL checksum mismatch"; exit 1; }
extra=$(comm -13 <(awk '{print $2}' SHA256SUMS | sed 's|^\./||' | sort) \
  <(find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig | sed 's|^\./||' | sort))
[[ -z "$extra" ]] || { echo "FAIL files not covered by SHA256SUMS: $extra"; exit 1; }
missing=$(sed -n 's/^missing: //p' MANIFEST)
if [[ "$missing" != "none" && "$allow" != 1 ]]; then
  echo "FAIL bundle is incomplete (missing: $missing); pass --allow-missing to accept"
  exit 1
fi
echo "ok   bundle verified ($(wc -l < SHA256SUMS) files; missing: $missing)"
