#!/usr/bin/env bash
# Offline tests for the daily third-party image scan and the release SBOM licence check:
#  - make sec-images-third-party scans every pinned image, although the lists arrive one image a
#    line (a newline in the shell loop broke every daily scan from 14 to 21 Dec 2026);
#  - one failing image fails the scan, and the others are still scanned;
#  - scripts/sbom-licenses.sh gives SURYA's own module its licence and refuses a package without one.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# A stand-in trivy: logs each image it is asked to scan, and fails for images named *bad*.
mkdir -p "$tmp/bin"
cat > "$tmp/bin/trivy" <<'T'
#!/usr/bin/env bash
img="${*: -1}"; echo "$img" >> "$SCAN_LOG"
[[ "$img" != *bad* ]]
T
chmod +x "$tmp/bin/trivy"
export SCAN_LOG="$tmp/scanned"

echo "== daily third-party image scan (make sec-images-third-party)"
want=$( (deploy/airgap/third-party-images.sh; deploy/airgap/third-party-images.sh deploy/compose/compose.quickstart.yaml) | sort)
[[ $(wc -l <<<"$want") -ge 5 ]] && ok "third-party image lists name $(wc -l <<<"$want") images" || ko "image lists too short: $want"
: > "$SCAN_LOG"
if out=$(make --no-print-directory sec-images-third-party BIN="$tmp/bin" 2>&1); then ok "sec-images-third-party runs"
else ko "sec-images-third-party failed: $(tail -2 <<<"$out")"; fi
[[ "$(sort "$SCAN_LOG")" == "$want" ]] && ok "every pinned third-party image was scanned" ||
  ko "scanned [$(tr '\n' ' ' <"$SCAN_LOG")], want [$(tr '\n' ' ' <<<"$want")]"

: > "$SCAN_LOG"
make --no-print-directory scan-images BIN="$tmp/bin" SCAN_IMAGES="$(printf 'one\nbad\nthree\n')" >/dev/null 2>&1 &&
  ko "a failing image must fail the scan" || ok "a failing image fails the scan"
[[ "$(tr '\n' ' ' <"$SCAN_LOG")" == "one bad three " ]] && ok "the images after a failing one are still scanned" ||
  ko "scanned [$(tr '\n' ' ' <"$SCAN_LOG")], want [one bad three]"

echo "== release SBOM licences (scripts/sbom-licenses.sh)"
cat > "$tmp/good.cdx.json" <<'J'
{"components":[
 {"type":"library","name":"github.com/NagaRameshKB/surya","purl":"pkg:golang/github.com/NagaRameshKB/surya@v0.1.0"},
 {"type":"library","name":"stdlib","purl":"pkg:golang/stdlib@1.27.5","licenses":[{"license":{"id":"BSD-3-Clause"}}]},
 {"type":"library","name":"github.com/x/y","purl":"pkg:golang/github.com/x/y@v1.0.0","licenses":[{"expression":"MIT"}]},
 {"type":"file","name":"/app"}]}
J
scripts/sbom-licenses.sh "$tmp/good.cdx.json" >/dev/null 2>&1 && ok "complete SBOM passes" || ko "complete SBOM refused"
[[ "$(jq -r '.components[0].licenses[0].license.id' "$tmp/good.cdx.json")" == Apache-2.0 ]] &&
  ok "SURYA's own module gets Apache-2.0" || ko "SURYA's own module has no licence"
jq '.components += [{"type":"library","name":"github.com/no/licence","purl":"pkg:golang/github.com/no/licence@v1.0.0"}]' \
  "$tmp/good.cdx.json" > "$tmp/bad.cdx.json"
out=$(scripts/sbom-licenses.sh "$tmp/bad.cdx.json" 2>&1) && ko "a package without a licence must fail" ||
  { grep -q 'pkg:golang/github.com/no/licence@v1.0.0' <<<"$out" && ok "a package without a licence fails and is named" ||
    ko "failure does not name the package: $out"; }
# The package that stopped the v0.1.1 release at its last image: no licence in its zip, a reviewed override.
jq '.components += [{"type":"library","name":"o","purl":"pkg:golang/github.com/nexus-rpc/nexus-proto-annotations@v0.1.0"}]' \
  "$tmp/good.cdx.json" > "$tmp/override.cdx.json"
scripts/sbom-licenses.sh "$tmp/override.cdx.json" >/dev/null 2>&1 && [[ "$(jq -r '.components[-1].licenses[0].expression' "$tmp/override.cdx.json")" == MIT ]] &&
  ok "a reviewed licence override completes the SBOM" || ko "a package with a reviewed override is refused"
# Every image passes its checks before the first one is pushed: a failure must not leave half a release.
[[ $(grep -n 'image-sbom.sh "docker:' scripts/release-images.sh | cut -d: -f1) -lt $(grep -n '^done' scripts/release-images.sh | head -1 | cut -d: -f1) &&
  $(grep -n '^done' scripts/release-images.sh | head -1 | cut -d: -f1) -lt $(grep -n -- '--push' scripts/release-images.sh | head -1 | cut -d: -f1) ]] &&
  ok "all images are checked before any is pushed" || ko "release-images.sh pushes before every image is checked"
grep -q 'scripts/sbom-licenses.sh' scripts/image-sbom.sh && grep -q 'scripts/license-audit.sh' scripts/image-sbom.sh &&
  grep -q 'SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true' scripts/image-sbom.sh &&
  ok "image SBOMs are scanned with licences and checked" || ko "image-sbom.sh does not check SBOM licences"
grep -q 'SBOM_INPUT_OUT="build/license-input-' scripts/image-sbom.sh && ok "the licence gate's working files stay out of the release" ||
  ko "image-sbom.sh writes its working files where the release picks up SBOMs"
[[ "$(make -n sec-images 2>/dev/null)" == *image-sbom.sh* ]] && ok "CI checks image licences as the release does" ||
  ko "make sec-images does not run image-sbom.sh: only the release would find a licence problem"

echo "supply-chain scan tests: $pass passed, $fail failed"
(( fail == 0 ))
