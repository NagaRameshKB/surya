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
grep -q 'scripts/sbom-licenses.sh' scripts/release-images.sh && grep -q 'SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true' scripts/release-images.sh &&
  ok "release image SBOMs are scanned with licences and checked" || ko "release-images.sh does not check SBOM licences"

echo "supply-chain scan tests: $pass passed, $fail failed"
(( fail == 0 ))
