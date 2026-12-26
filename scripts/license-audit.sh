#!/usr/bin/env bash
# Permissive license gate (Rule 4). Deny-by-default; see policy/rego/surya/supplychain/license/license.rego.
#  1. Gate self-test: the proposed stack must pass AND every rejected alternative must be denied.
#  2. Repository SBOM (CycloneDX, from `make sbom`) normalised and evaluated by the same policy.
#  3. The console's npm lockfile, dev dependencies included.
#  Python packages that syft finds only in sdk/python/*/uv.lock get scope "pypi-client": the policy's
#  client_packages rule (PSF-2.0 and named, reviewed exceptions) applies to them and nothing else.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
opa=".bin/opa"
pol=(-d policy/rego -d policy/data)
q='data.surya.supplychain.license'
fail=0

deny_count() { "$opa" eval -f raw "${pol[@]}" -i "$1" "count($q.deny)"; }

echo "== stack manifest (supply-chain/stack-manifest.json)"
n=$(jq '.components | length' supply-chain/stack-manifest.json)
d=$(deny_count supply-chain/stack-manifest.json)
if [[ "$d" == "0" ]]; then echo "ok   $n proposed components, 0 denied"; else
  echo "FAIL $d of $n proposed components denied:"; "$opa" eval -f pretty "${pol[@]}" -i supply-chain/stack-manifest.json "$q.deny"; fail=1; fi

echo "== gate self-test (supply-chain/fixtures/rejected-alternatives.json)"
n=$(jq '.components | length' supply-chain/fixtures/rejected-alternatives.json)
d=$(deny_count supply-chain/fixtures/rejected-alternatives.json)
if [[ "$d" == "$n" ]]; then echo "ok   all $n rejected alternatives denied"; else
  echo "FAIL only $d of $n rejected alternatives denied — the gate is leaking"; fail=1; fi

sbom="${SBOM:-build/sbom/repo.cdx.json}"
norm="${SBOM_INPUT_OUT:-build/sbom/license-input.json}"
mkdir -p "$(dirname "$norm")"
echo "== repository SBOM ($sbom)"
if [[ ! -f "$sbom" ]]; then echo "FAIL $sbom missing — run 'make sbom' first"; exit 1; fi
root_ref=$(jq -r '.metadata.component["bom-ref"] // ""' "$sbom")
jq --arg root "$root_ref" --slurpfile ov supply-chain/license-overrides.json '
  def base: (.purl // "") | sub("@.*$"; "");
  {components: [ .components[]?
  | select(.type != "file" and .["bom-ref"] != $root)
  | select((.purl // "") | ascii_downcase | startswith("pkg:golang/github.com/nagarameshkb/surya") | not)
  | {name: .name, version: (.version // ""),
     scope: ( ((.purl // "") | capture("^pkg:(?<t>[^/]+)").t // "unknown") as $t
              | [ .properties[]? | select(.name | startswith("syft:location:")) | .value ] as $at
              | if $t == "pypi" and ($at | length) > 0 and all($at[]; startswith("/sdk/python/"))
                then "pypi-client" else $t end ),
     license: (( [ .licenses[]? | (.expression // .license.id // .license.name) ] | map(select(. != null))
                 | if length > 0 then join(" AND ") else null end )
               // $ov[0].overrides[base].license // "NOASSERTION") } ]}' "$sbom" > "$norm"
n=$(jq '.components | length' "$norm")
d=$(deny_count "$norm")
if [[ "$d" == "0" ]]; then echo "ok   $n third-party components in SBOM, 0 denied"; else
  echo "FAIL $d of $n SBOM components denied:"; "$opa" eval -f pretty "${pol[@]}" -i "$norm" "$q.deny"; fail=1; fi

# 3. Every npm package the console's lockfile resolves, build tooling included (syft lists only
#    runtime dependencies; a dev-only bundler can still pull a copyleft dependency, M6).
lock="web/package-lock.json"
echo "== console lockfile ($lock, dev dependencies included)"
npm_in="build/sbom/license-input-npm.json"
mkdir -p "$(dirname "$npm_in")"
jq '{components: [ .packages | to_entries[] | select(.key != "")
  | {name: (.key | sub("^.*node_modules/"; "")), version: (.value.version // ""), scope: "npm",
     license: (.value.license // "NOASSERTION")} ]}' "$lock" > "$npm_in"
n=$(jq '.components | length' "$npm_in")
d=$(deny_count "$npm_in")
if [[ "$d" == "0" ]]; then echo "ok   $n npm packages, 0 denied"; else
  echo "FAIL $d of $n npm packages denied:"; "$opa" eval -f pretty "${pol[@]}" -i "$npm_in" "$q.deny"; fail=1; fi

exit "$fail"
