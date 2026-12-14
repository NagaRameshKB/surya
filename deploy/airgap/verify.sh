#!/usr/bin/env bash
# Verifies an air-gap bundle on the offline side before anything is loaded from it.
# Usage: verify.sh <bundle-dir> [--allow-missing] --cosign-pub <key.pub>
#        verify.sh <bundle-dir> [--allow-missing] --cosign-identity <regexp> [--cosign-issuer <url>] [--trusted-root <json>]
#        verify.sh <bundle-dir> [--allow-missing] --unsigned   (checksums only: an unsigned bundle you built)
# Fails on any checksum mismatch, any file not listed in SHA256SUMS, a missing part (unless
# --allow-missing), a bad signature, or no signature check at all unless --unsigned is given:
# checksums alone prove nothing about who made the bundle.
# Keyless (release workflow): the identity is the workflow, for example
#   '^https://github.com/NagaRameshKB/surya/.github/workflows/release.yml@refs/tags/v'
# Offline, pass --trusted-root with the Sigstore trusted_root.json copied from the connected side.
set -euo pipefail
dir="${1:?usage: verify.sh <bundle-dir> [--allow-missing] (--cosign-pub <key.pub> | --cosign-identity <regexp> | --unsigned)}"
shift
allow=0 unsigned=0 pub="" ident="" issuer="https://token.actions.githubusercontent.com" root=""
while (( $# )); do
  case "$1" in
    --allow-missing) allow=1 ;;
    --unsigned) unsigned=1 ;;
    --cosign-pub) pub="${2:?}"; shift ;;
    --cosign-identity) ident="${2:?}"; shift ;;
    --cosign-issuer) issuer="${2:?}"; shift ;;
    --trusted-root) root="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
if [[ -z "$pub" && -z "$ident" && "$unsigned" != 1 ]]; then
  echo "FAIL no signature check requested: pass --cosign-pub or --cosign-identity (or --unsigned for a bundle you built)"
  exit 1
fi
# cosign: from PATH at the offline site, else the repository's pinned copy (release workflow).
cosign="$(command -v cosign || true)"
here="$(cd "$(dirname "$0")" && pwd)"
[[ -z "$cosign" && -x "$here/../../.bin/cosign" ]] && cosign="$here/../../.bin/cosign"
if [[ -z "$cosign" && ( -n "$pub" || -n "$ident" ) ]]; then
  echo "FAIL cosign not found: put it on PATH to check the signature"
  exit 1
fi
cd "$dir"
[[ -f SHA256SUMS && -f MANIFEST ]] || { echo "FAIL not a bundle (SHA256SUMS/MANIFEST missing)"; exit 1; }
grep -q '^bundle-format: surya-airgap/1$' MANIFEST || { echo "FAIL unknown bundle format"; exit 1; }
if [[ -n "$ident" ]]; then
  args=(--bundle SHA256SUMS.sigstore.json --certificate-identity-regexp "$ident" --certificate-oidc-issuer "$issuer")
  [[ -n "$root" ]] && args+=(--offline --trusted-root "$root")
  [[ -f SHA256SUMS.sigstore.json ]] || { echo "FAIL no keyless signature (SHA256SUMS.sigstore.json)"; exit 1; }
  "$cosign" verify-blob "${args[@]}" SHA256SUMS || { echo "FAIL signature"; exit 1; }
fi
if [[ -n "$pub" ]]; then
  "$cosign" verify-blob --key "$pub" --signature SHA256SUMS.sig SHA256SUMS || { echo "FAIL signature"; exit 1; }
fi
sha256sum --quiet --strict -c SHA256SUMS || { echo "FAIL checksum mismatch"; exit 1; }
extra=$(comm -13 <(awk '{print $2}' SHA256SUMS | sed 's|^\./||' | sort) \
  <(find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig ! -name SHA256SUMS.sigstore.json | sed 's|^\./||' | sort))
[[ -z "$extra" ]] || { echo "FAIL files not covered by SHA256SUMS: $extra"; exit 1; }
missing=$(sed -n 's/^missing: //p' MANIFEST)
if [[ "$missing" != "none" && "$allow" != 1 ]]; then
  echo "FAIL bundle is incomplete (missing: $missing); pass --allow-missing to accept"
  exit 1
fi
sig=signed; [[ -z "$pub" && -z "$ident" ]] && sig="UNSIGNED, checksums only"
echo "ok   bundle verified ($(wc -l < SHA256SUMS) files; missing: $missing; $sig)"
