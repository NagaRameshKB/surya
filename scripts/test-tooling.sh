#!/usr/bin/env bash
# Tests for the repository's own guard rails (M0 acceptance A7, A8, A11).
# Fake secrets are assembled at runtime so that no secret-shaped string is ever committed.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }

expect_hook() { # <expected-exit> <description> <json>
  local want="$1" desc="$2" json="$3" got
  CLAUDE_PROJECT_DIR="$root" .claude/hooks/pre-tool-guard.sh <<<"$json" >/dev/null 2>&1
  got=$?
  [[ "$got" == "$want" ]] && ok "pre-tool hook: $desc (exit $got)" || ko "pre-tool hook: $desc (want $want, got $got)"
}
write_json() { jq -cn --arg p "$1" --arg c "$2" '{tool_name:"Write",tool_input:{file_path:$p,content:$c}}'; }
edit_json() { jq -cn --arg p "$1" --arg c "$2" '{tool_name:"Edit",tool_input:{file_path:$p,old_string:"x",new_string:$c}}'; }
bash_json() { jq -cn --arg c "$1" '{tool_name:"Bash",tool_input:{command:$c}}'; }

aws="AKIA""QWERTYUIOPASDFGH"
pk="-----BEGIN ""RSA PRIVATE KEY-----"
ghp="ghp_""$(printf 'a%.0s' {1..36})"
ant="sk-ant-""api03-$(printf 'Z%.0s' {1..30})"
dsn="postgres://surya:""hunter22@db:5432/app"

echo "== Claude Code pre-tool hook"
expect_hook 2 "blocks writing .env" "$(write_json "$root/.env" 'A=1')"
expect_hook 2 "blocks writing a .pem file" "$(write_json "$root/certs/tls.pem" 'x')"
expect_hook 0 "allows .env.example" "$(write_json "$root/.env.example" 'DATABASE_URL=')"
expect_hook 2 "blocks AWS access key in Go file" "$(write_json "$root/internal/x/x.go" "var k = \"$aws\"")"
expect_hook 2 "blocks private key in Edit" "$(edit_json "$root/deploy/x.yaml" "$pk")"
expect_hook 2 "blocks GitHub token" "$(write_json "$root/a.md" "token: $ghp")"
expect_hook 2 "blocks Anthropic API key" "$(write_json "$root/a.ts" "const k='$ant'")"
expect_hook 2 "blocks DSN with inline password" "$(write_json "$root/deploy/c.yaml" "url: $dsn")"
expect_hook 0 "allows benign Go source" "$(write_json "$root/internal/x/x.go" 'package x')"
expect_hook 2 "blocks git commit --no-verify" "$(bash_json 'git commit -m x --no-verify')"
expect_hook 2 "blocks git push --force" "$(bash_json 'git push --force origin main')"
expect_hook 2 "blocks core.hooksPath change" "$(bash_json 'git config core.hooksPath /dev/null')"
expect_hook 0 "allows ordinary commands" "$(bash_json 'make verify-all')"

echo "== Claude Code post-tool hook"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '{bad json' > "$tmp/bad.json"
jq -cn --arg p "$tmp/bad.json" '{tool_input:{file_path:$p}}' | .claude/hooks/post-tool-format.sh >/dev/null 2>&1
[[ $? == 2 ]] && ok "post-tool hook rejects invalid JSON" || ko "post-tool hook rejects invalid JSON"
mkdir -p "$tmp/contracts/jsonschema"
echo '{"type":"object"}' > "$tmp/contracts/jsonschema/s.json"
jq -cn --arg p "$tmp/contracts/jsonschema/s.json" '{tool_input:{file_path:$p}}' | .claude/hooks/post-tool-format.sh >/dev/null 2>&1
[[ $? == 2 ]] && ok "post-tool hook requires \$schema/\$id on contracts" || ko "post-tool hook requires \$schema/\$id"

echo "== hooks are wired in .claude/settings.json"
jq -e '.hooks.PreToolUse[0].hooks[0].command | test("pre-tool-guard.sh")' .claude/settings.json >/dev/null &&
  ok "PreToolUse wired" || ko "PreToolUse wired"
jq -e '.hooks.PostToolUse[0].hooks[0].command | test("post-tool-format.sh")' .claude/settings.json >/dev/null &&
  ok "PostToolUse wired" || ko "PostToolUse wired"
jq -e '.hooks.Stop[0].hooks[0].command | test("stop-regression-gate.sh")' .claude/settings.json >/dev/null &&
  ok "Stop hook (regression gates) wired" || ko "Stop hook wired"

echo "== GitHub Actions supply chain"
unpinned=$(grep -hE '^\s*-?\s*uses:' .github/workflows/*.yml deploy/github/*.yaml | grep -vE '@[0-9a-f]{40}(\s|$)' || true)
[[ -z "$unpinned" ]] && ok "every action pinned to a full commit SHA" || ko "unpinned actions: $unpinned"
for wf in .github/workflows/*.yml; do
  grep -qE '^permissions:\s*$' "$wf" && grep -A2 -E '^permissions:' "$wf" | grep -qE 'contents:\s*read' &&
    ok "$wf: top-level token is read-only" || ko "$wf: missing read-only top-level permissions"
  grep -q 'pull_request_target' "$wf" && ko "$wf uses pull_request_target" || ok "$wf: no pull_request_target"
done

echo "== suite runner never passes silently"
mkdir -p "$tmp/suite"
out=$(scripts/suite.sh demo M9 "$tmp/suite" false 2>&1)
[[ $? == 0 && "$out" == PENDING\(M9\)* ]] && ok "empty suite reports PENDING" || ko "empty suite reports PENDING"
touch "$tmp/suite/x_test.go"
scripts/suite.sh demo M9 "$tmp/suite" false >/dev/null 2>&1
[[ $? != 0 ]] && ok "existing suite propagates failure" || ko "existing suite propagates failure"

echo "== license gate on SBOMs (deny-by-default)"
sbom_case() { # <expected-exit> <desc> <components-json>
  jq -n --argjson c "$3" '{metadata:{component:{"bom-ref":"root"}},components:$c}' > "$tmp/s.cdx.json"
  SBOM="$tmp/s.cdx.json" SBOM_INPUT_OUT="$tmp/in.json" scripts/license-audit.sh >/dev/null 2>&1
  local got=$?
  [[ "$got" == "$1" ]] && ok "license gate: $2" || ko "license gate: $2 (want $1, got $got)"
}
sbom_case 0 "MIT library passes" '[{"type":"library","name":"a","purl":"pkg:golang/x/a@v1","licenses":[{"license":{"id":"MIT"}}]}]'
sbom_case 1 "unlicensed library denied" '[{"type":"library","name":"m","purl":"pkg:golang/x/m@v1"}]'
sbom_case 1 "AGPL library denied" '[{"type":"library","name":"g","purl":"pkg:npm/g@1","licenses":[{"license":{"id":"AGPL-3.0-only"}}]}]'
sbom_case 1 "MIT AND GPL expression denied" '[{"type":"library","name":"e","purl":"pkg:npm/e@1","licenses":[{"expression":"MIT AND GPL-3.0-only"}]}]'
sbom_case 0 "curated override applies" '[{"type":"library","name":"actions/checkout","purl":"pkg:github/actions/checkout@v7"}]'

echo "== tools.lock integrity"
bad=$(awk '$1=="bin" && $5 !~ /^[0-9a-f]{64}$/' scripts/tools.lock)
[[ -z "$bad" ]] && ok "every binary tool has a SHA-256 pin" || ko "tool without sha256: $bad"

echo "== check-updates (scripts/test-check-updates.sh)"
scripts/test-check-updates.sh && ok "check-updates tests pass" || ko "check-updates tests fail"
echo "== image scans and SBOM licences (scripts/test-supply-chain-scans.sh)"
scripts/test-supply-chain-scans.sh && ok "supply-chain scan tests pass" || ko "supply-chain scan tests fail"

echo "== tampered tool download is refused"
mkdir -p "$tmp/mirror" "$tmp/tbin"
printf 'not-the-real-binary' > "$tmp/mirror/opa"
printf 'bin opa v0 https://example.invalid/opa %s\n' "$(printf '0%.0s' {1..64})" > "$tmp/tools.lock"
out=$(TOOLS_LOCK="$tmp/tools.lock" TOOLS_BIN="$tmp/tbin" TOOLS_MIRROR="file://$tmp/mirror" scripts/install-tools.sh 2>&1)
rc=$?
[[ $rc != 0 && "$out" == *"CHECKSUM MISMATCH"* && ! -e "$tmp/tbin/opa" ]] && ok "checksum mismatch aborts install" ||
  ko "checksum mismatch aborts install (rc=$rc)"

echo "== structural limits are enforced"
mkdir -p "$tmp/lim/internal"
seq 1 210 > "$tmp/lim/CLAUDE.md"
ln -s CLAUDE.md "$tmp/lim/AGENTS.md"
scripts/check-limits.sh "$tmp/lim" >/dev/null 2>&1 && ko "210-line CLAUDE.md rejected" || ok "210-line CLAUDE.md rejected"
seq 1 10 > "$tmp/lim/CLAUDE.md"
{ echo "package x"; seq 1 300 | sed 's#^#// #'; } > "$tmp/lim/internal/big.go"
scripts/check-limits.sh "$tmp/lim" >/dev/null 2>&1 && ko "300+ line source file rejected" || ok "300+ line source file rejected"
rm "$tmp/lim/internal/big.go" "$tmp/lim/AGENTS.md"
cp "$tmp/lim/CLAUDE.md" "$tmp/lim/AGENTS.md"
scripts/check-limits.sh "$tmp/lim" >/dev/null 2>&1 && ko "AGENTS.md copy (not symlink) rejected" || ok "AGENTS.md copy (not symlink) rejected"

echo "== deployment images are pinned and agree (M6)"
unpinned=$(grep -hE '^\s*image:' deploy/compose/compose.yaml | grep -v 'SURYA_REGISTRY' | grep -v '@sha256:[0-9a-f]\{64\}' || true)
[[ -z "$unpinned" ]] && ok "every third-party compose image is pinned by digest" || ko "unpinned images: $unpinned"
listed=$(deploy/airgap/third-party-images.sh 2>/dev/null) && ok "air-gap image list derives from compose (fully qualified, by digest)" || ko "third-party-images.sh failed"
[[ $(wc -l <<<"$listed") -eq $(grep -E '^\s*image:' deploy/compose/compose.yaml | grep -cv '\${') ]] && ok "air-gap list covers every third-party compose image" || ko "air-gap list incomplete: $listed"
printf 'services:\n  x:\n    image: nats:2.12.4\n' > "$tmp/unpinned.yaml"
deploy/airgap/third-party-images.sh "$tmp/unpinned.yaml" >/dev/null 2>&1 && ko "image list refuses an unpinned image" || ok "image list refuses an unpinned image"
grep -qE '^FROM (--platform=[^ ]+ )?[^ ]+@sha256:[0-9a-f]{64} AS build$' Dockerfile && ok "Dockerfile build image pinned by digest" || ko "Dockerfile build image not pinned"

echo "== compose internal PKI (issue 8)"
pki="$tmp/pki"
if deploy/compose/make-pki.sh "$pki" >/dev/null 2>&1 \
  && openssl verify -CAfile "$pki/ca.crt" "$pki/nats/tls.crt" "$pki/postgres/tls.crt" >/dev/null 2>&1; then
  ok "make-pki issues NATS and PostgreSQL certificates under one CA"
else ko "make-pki failed"; fi
openssl x509 -in "$pki/postgres/tls.crt" -noout -ext subjectAltName 2>/dev/null | grep -q 'DNS:postgres' \
  && ok "PostgreSQL certificate names the compose host" || ko "PostgreSQL certificate SAN"
[[ "$(stat -c %a "$pki"/{postgres,nats,temporal,surya-gw,surya-agentgw}/tls.key "$pki/ca.key" | sort -u)" == 600 ]] \
  && ok "PKI private keys are mode 0600" || ko "PKI private key permissions"
for id in surya-gw surya-agentgw; do # NATS maps these subjects to per-service permissions
  openssl x509 -in "$pki/$id/tls.crt" -noout -subject -ext extendedKeyUsage 2>/dev/null | tr -d ' ' \
    | grep -q "subject=CN=$id" && openssl verify -CAfile "$pki/ca.crt" -purpose sslclient "$pki/$id/tls.crt" >/dev/null 2>&1 \
    && ok "make-pki issues a client certificate CN=$id" || ko "client certificate $id"
done
openssl verify -CAfile "$pki/ca.crt" -purpose sslserver "$pki/temporal/tls.crt" >/dev/null 2>&1 \
  && openssl x509 -in "$pki/temporal/tls.crt" -noout -ext subjectAltName 2>/dev/null | grep -q 'DNS:temporal' \
  && ok "make-pki issues the Temporal server certificate" || ko "Temporal certificate"
deploy/compose/make-pki.sh "$pki" >/dev/null 2>&1 && ko "make-pki overwrote an existing CA" || ok "make-pki refuses to overwrite an existing CA"
grep -q 'ssl_min_protocol_version=TLSv1.3' deploy/compose/compose.yaml && grep -q 'min_version: "1.3"' deploy/compose/config/nats.conf \
  && ok "compose PostgreSQL and NATS require TLS 1.3" || ko "compose data services without TLS"
echo "== compose service authentication"
csvc() { POSTGRES_PASSWORD=x TEMPORAL_DB_PASSWORD=x SURYA_ADMIN_DSN=x SURYA_DB_DSN=x SURYA_HALT_SEED=x SURYA_KEK=x \
  SURYA_CACHE_KEY=x docker compose -f deploy/compose/compose.yaml config --format json 2>/dev/null | jq -c ".services[\"$1\"]"; }
if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
  grep -q 'verify_and_map: true' deploy/compose/config/nats.conf && grep -q 'user: "CN=surya-gw"' deploy/compose/config/nats.conf \
    && ok "compose NATS authenticates clients by certificate" || ko "compose NATS accepts anonymous clients"
  scripts/test-temporal-compose.sh >/dev/null && ok "compose Temporal: mutual TLS, own role, setup jobs (scripts/test-temporal-compose.sh)" \
    || ko "compose Temporal tests fail (scripts/test-temporal-compose.sh)"
  [[ "$(jq -c '.networks | keys' <<<"$(csvc ollama)")" == '["models"]' ]] \
    && ok "compose model server is isolated from NATS, Temporal and PostgreSQL" || ko "compose model server shares the data network"
else
  echo "skip: docker compose not available"
fi
git check-ignore -q deploy/compose/pki/ca.key && ok "compose PKI is git-ignored" || ko "compose PKI not git-ignored"

echo "== air-gap bundle verification refuses tampering (M6)"
b="$tmp/bundle"
mkdir -p "$b/bin"
echo "payload" > "$b/bin/x"
printf 'bundle-format: surya-airgap/1\nmissing: none\n' > "$b/MANIFEST"
(cd "$b" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
deploy/airgap/verify.sh "$b" >/dev/null 2>&1 && ko "unsigned bundle rejected without --unsigned" || ok "unsigned bundle rejected without --unsigned"
deploy/airgap/verify.sh "$b" --unsigned >/dev/null 2>&1 && ok "intact bundle verifies" || ko "intact bundle verifies"
echo "tampered" > "$b/bin/x"
deploy/airgap/verify.sh "$b" --unsigned >/dev/null 2>&1 && ko "modified file rejected" || ok "modified file rejected"
echo "payload" > "$b/bin/x"
echo "smuggled" > "$b/bin/extra"
deploy/airgap/verify.sh "$b" --unsigned >/dev/null 2>&1 && ko "unlisted file rejected" || ok "unlisted file rejected"
rm "$b/bin/extra"
printf 'bundle-format: surya-airgap/1\nmissing: images\n' > "$b/MANIFEST"
(cd "$b" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
deploy/airgap/verify.sh "$b" --unsigned >/dev/null 2>&1 && ko "incomplete bundle rejected by default" || ok "incomplete bundle rejected by default"
deploy/airgap/verify.sh "$b" --unsigned --allow-missing >/dev/null 2>&1 && ok "incomplete bundle accepted only when allowed" || ko "incomplete bundle accepted only when allowed"
PATH="$PWD/.bin:$PATH" deploy/airgap/verify.sh "$b" --allow-missing --cosign-identity '^https://github.com/x/' >/dev/null 2>&1 \
  && ko "keyless identity required but no signature: rejected" || ok "keyless identity required but no signature: rejected"
echo '{}' > "$b/SHA256SUMS.sigstore.json"
PATH="$PWD/.bin:$PATH" deploy/airgap/verify.sh "$b" --allow-missing --cosign-identity '^https://github.com/x/' >/dev/null 2>&1 \
  && ko "forged keyless signature rejected" || ok "forged keyless signature rejected"
out=$(PATH=/usr/bin:/bin deploy/airgap/verify.sh "$b" --allow-missing --cosign-identity '^https://github.com/x/' 2>&1)
[[ "$out" != *"command not found"* && "$out" == *"FAIL signature"* ]] && ok "cosign off PATH: the pinned .bin/cosign checks the signature" ||
  ko "cosign off PATH: $out"
rm "$b/SHA256SUMS.sigstore.json"

echo "== console source has no HTML sinks or persistent token storage (M6)"
# React escapes text; these are the ways around it, and the places a token could outlive the tab.
sinks='dangerouslySetInnerHTML|\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function\(|localStorage|indexedDB|document\.cookie'
console_sinks() { grep -rnE "$sinks" "$1" --include='*.ts' --include='*.tsx' | grep -vE '^[^:]+:[0-9]+:\s*//' || true; }
found=$(console_sinks web/src)
[[ -z "$found" ]] && ok "web/src uses no HTML sink, eval or persistent storage" || ko "console sinks: $found"
mkdir -p "$tmp/websrc" && echo 'export const X = () => <div dangerouslySetInnerHTML={{__html: s}} />;' > "$tmp/websrc/x.tsx"
[[ -n "$(console_sinks "$tmp/websrc")" ]] && ok "sink check catches dangerouslySetInnerHTML" || ko "sink check catches dangerouslySetInnerHTML"
echo 'localStorage.setItem("t", tok);' > "$tmp/websrc/y.ts"
[[ $(console_sinks "$tmp/websrc" | wc -l) -eq 2 ]] && ok "sink check catches localStorage" || ko "sink check catches localStorage"

echo "== release plan: automatic patch release only after a Dependabot change"
rp="$tmp/rp" && mkdir -p "$rp" && (cd "$rp" && git init -q && git -c user.name=a -c user.email=a@b commit -q --allow-empty -m a && git tag v1.0.0)
plan() { (cd "$rp" && EVENT=$1 REF=$2 INPUT_VERSION=${3:-} "$OLDPWD/scripts/release-plan.sh" 2>/dev/null) | tr '\n' ' '; }
[[ "$(plan push refs/heads/main)" == "release=false "* ]] && ok "no release without a dependency update" || ko "released without a dependency update"
(cd "$rp" && git -c user.name='dependabot[bot]' -c user.email=d@b commit -q --allow-empty -m bump)
[[ "$(plan push refs/heads/main)" == "release=true version=v1.0.1 "* ]] && ok "Dependabot change -> patch release v1.0.1" || ko "no patch release after Dependabot: $(plan push refs/heads/main)"
[[ -z "$(plan workflow_dispatch "" v1.0.0)" ]] && ok "manual release refuses an existing tag" || ko "manual release reused a tag"
[[ "$(plan push refs/tags/v1.x)" == "release=false "* ]] && ok "non-semver tag not released" || ko "non-semver tag released"

echo "== Python package release: tag picks the package and environment, versions must agree"
sp() { scripts/release-sdk-plan.sh "$1" 2>/dev/null | tr '\n' ' '; }
have=$(sed -n 's/^version = "\(.*\)"$/\1/p' sdk/python/surya-sdk/pyproject.toml | head -1)
[[ "$(sp "sdk-py/v$have")" == "dir=sdk/python/surya-sdk environment=pypi " ]] && ok "sdk-py tag -> surya-sdk from environment pypi" || ko "sdk-py tag: $(sp "sdk-py/v$have")"
[[ -z "$(sp sdk-py/v99.0.0)" ]] && ok "tag version other than the package's refused" || ko "mismatched sdk-py version released"
[[ -z "$(sp v1.0.0)" && -z "$(sp sdk-py/v1.x)" ]] && ok "unknown or non-semver tags refused" || ko "release-sdk accepted a bad tag"
f=.github/workflows/release-sdk.yml
grep -q 'id-token: write' "$f" && ! grep -qiE 'password|api[-_]token|secrets\.' "$f" && ok "release-sdk publishes by trusted publishing only" ||
  ko "release-sdk.yml uses a stored credential or lacks id-token"

echo "== workflows that run DB tests install PostgreSQL 18 + pgvector first"
for wf in ci release compat; do
  f=".github/workflows/$wf.yml"
  pg=$(grep -n 'scripts/install-pg18.sh' "$f" | head -1 | cut -d: -f1)
  db=$(grep -nE 'run: .*make (test-unit|verify-all|test-compat-self)' "$f" | head -1 | cut -d: -f1)
  [[ -n "$pg" && -n "$db" && "$pg" -lt "$db" ]] && ok "$wf.yml installs PostgreSQL 18 before its DB tests" ||
    ko "$wf.yml runs DB tests without scripts/install-pg18.sh first"
done

echo "== air-gap bundle: skopeo gets name@digest, never name:tag@digest"
dr() { deploy/airgap/digest-ref.sh "$1" 2>/dev/null; }
[[ "$(dr docker.io/pgvector/pgvector:1.0.0-pg18@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)" == "docker.io/pgvector/pgvector@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ]] && ok "tag dropped, digest kept" || ko "digest-ref: $(dr docker.io/pgvector/pgvector:1.0.0-pg18@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)"
[[ "$(dr localhost:5000/surya@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)" == "localhost:5000/surya@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ]] && ok "registry port kept" || ko "digest-ref port: $(dr localhost:5000/surya@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)"
[[ "$(dr ghcr.io/o/surya-gw@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)" == "ghcr.io/o/surya-gw@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ]] && ok "untagged ref unchanged" || ko "digest-ref untagged"
dr docker.io/nats:2.15.3 >/dev/null && ko "unpinned ref accepted" || ok "unpinned ref refused"
for r in $(deploy/airgap/third-party-images.sh); do
  [[ "$(dr "$r")" =~ ^[a-z0-9./_-]+(:[0-9]+)?(/[a-z0-9._-]+)*@sha256:[0-9a-f]{64}$ ]] || ko "shipped image $r does not reduce to name@digest"
done
grep -q 'digest-ref.sh "$ref"' deploy/airgap/bundle.sh && ok "bundle.sh copies by name@digest" || ko "bundle.sh copies refs with tag and digest"

echo "== release notes: hand-written notes lead, a .0 release needs them"
rn() { VERSION=$1 REPO=o/r IMAGES="ghcr.io/o/surya@sha256:ab" scripts/release-notes.sh 2>/dev/null; }
[[ "$(rn v0.1.0 | head -1)" == "# SURYA v0.1.0" ]] && ok "v0.1.0 notes start with docs/releases/v0.1.0.md" || ko "v0.1.0 notes: $(rn v0.1.0 | head -1)"
grep -q 'ghcr.io/o/surya@sha256:ab' <<<"$(rn v0.1.0)" && ok "notes list the image digests" || ko "notes lack the image digests" # no pipe: grep -q exits early, and pipefail reports the SIGPIPE
rn v9.9.0 >/dev/null && ko "a .0 release without notes was accepted" || ok "a .0 release without notes is refused"
[[ "$(rn v9.9.1 | head -1)" == "Images (sign: keyless, this workflow; SBOM attested):" ]] && ok "a patch release without notes lists images" || ko "patch release notes: $(rn v9.9.1 | head -1)"

echo "== DCO sign-off check (docs/design/contributor-onramp.md)"
dco_repo="$tmp/dco"
git init -q "$dco_repo"
g() { git -C "$dco_repo" -c user.name="Ada Dev" -c user.email="ada@example.test" -c commit.gpgsign=false "$@"; }
g commit -q --allow-empty -m base
dco_base=$(g rev-parse HEAD)
g commit -q --allow-empty -s -m "signed"
dco() { (cd "$dco_repo" && DCO_MAINTAINERS_FILE="$root/MAINTAINERS.md" "$root/scripts/check-dco.sh" "$@" >/dev/null 2>&1); }
dco "$dco_base" HEAD someone && ok "dco: signed-off commits pass" || ko "dco: signed-off commits refused"
g commit -q --allow-empty -m "unsigned"
dco "$dco_base" HEAD someone && ko "dco: unsigned commit accepted" || ok "dco: unsigned commit refused"
dco_unsigned=$(g rev-parse HEAD)
g reset -q --hard HEAD~1
g commit -q --allow-empty -m "other signer" -m "Signed-off-by: Bob Other <bob@example.test>"
dco "$dco_base" HEAD someone && ko "dco: sign-off by someone else accepted" || ok "dco: sign-off must match the author"
g reset -q --hard HEAD~1
g commit -q --allow-empty -m "case" -m "Signed-off-by: Ada Dev <ADA@example.test>"
dco "$dco_base" HEAD someone && ok "dco: email compared case-insensitively" || ko "dco: email case refused"
g checkout -q -b side "$dco_base" && g commit -q --allow-empty -s -m side && g checkout -q - &&
  g merge -q --no-ff --no-edit -m "merge (unsigned)" side
dco "$dco_base" HEAD someone && ok "dco: merge commits are not checked" || ko "dco: merge commit refused"
dco "$dco_base" "$dco_unsigned" NagaRameshKB && ok "dco: maintainer PR exempt" || ko "dco: maintainer PR not exempt"
dco "$dco_base" "$dco_unsigned" 'dependabot[bot]' && ok "dco: Dependabot exempt" || ko "dco: Dependabot not exempt"
dco "$dco_base" "$dco_unsigned" NagaRameshKB-fork && ko "dco: login prefix of a maintainer exempt" || ok "dco: only exact maintainer logins exempt"
dco "$dco_base" HEAD && ko "dco: missing argument accepted" || ok "dco: usage enforced"
grep -A20 '^  dco:' .github/workflows/ci.yml | grep -q 'scripts/check-dco.sh "$BASE_SHA" "$HEAD_SHA" "$PR_AUTHOR"' &&
  ok "ci.yml runs the DCO check with env-passed values" || ko "ci.yml does not run scripts/check-dco.sh safely"

echo "== CONTRIBUTING.md matches the toolchain and gates"
# "go 1.27" and "go 1.27.0" are one language version; `go get` (Dependabot) writes the second.
go_lang_ver() { printf '%s\n' "$1" | awk '/^go /{v = $2; sub(/\.0$/, "", v); print v; exit}'; }
[ "$(go_lang_ver 'go 1.27.0')" = 1.27 ] && [ "$(go_lang_ver 'go 1.27.1')" = 1.27.1 ] &&
  ok "go 1.27.0 reads as Go 1.27, go 1.27.1 kept" || ko "go directive normalised wrongly"
go_ver=$(go_lang_ver "$(cat go.mod)")
grep -qF "| Go | $go_ver " CONTRIBUTING.md && ok "CONTRIBUTING.md names Go $go_ver" || ko "CONTRIBUTING.md does not name Go $go_ver from go.mod"
node_ver=$(grep -oE 'node-version: "[0-9]+"' .github/workflows/ci.yml | head -1 | grep -oE '[0-9]+')
grep -qF "| Node.js | $node_ver " CONTRIBUTING.md && ok "CONTRIBUTING.md names Node $node_ver" || ko "CONTRIBUTING.md does not name Node $node_ver from ci.yml"
pg_ver=$(grep -oE 'postgresql-[0-9]+ ' scripts/install-pg18.sh | head -1 | grep -oE '[0-9]+')
grep -qF "| PostgreSQL server binaries + pgvector | $pg_ver " CONTRIBUTING.md && ok "CONTRIBUTING.md names PostgreSQL $pg_ver" || ko "CONTRIBUTING.md does not name PostgreSQL $pg_ver"
missing=""
for t in $(awk -F'[: ]' '/^verify-all:/{for (i = 3; i <= NF; i++) if ($i != "" && $i != "##") print $i; else if ($i == "##") exit}' Makefile); do
  grep -qF "| \`$t\` |" CONTRIBUTING.md || missing="$missing $t"
done
[[ -z "$missing" ]] && ok "CONTRIBUTING.md explains every verify-all target" || ko "CONTRIBUTING.md lacks verify-all targets:$missing"
for f in CODE_OF_CONDUCT.md GOVERNANCE.md MAINTAINERS.md .github/ISSUE_TEMPLATE/config.yml; do
  [[ -s "$f" ]] && ok "$f present" || ko "$f missing"
done
grep -q 'stays under the Apache License 2.0' GOVERNANCE.md && grep -q 'No feature released under it moves to a paid edition' GOVERNANCE.md &&
  ok "GOVERNANCE.md carries the licence pledge" || ko "GOVERNANCE.md lost the licence pledge"

echo "== regression gates (docs/design/regression-gates.md)"
if out=$(scripts/test-regression-gates.sh 2>&1); then ok "regression gates: $(tail -1 <<<"$out")"
else grep '^FAIL' <<<"$out"; ko "regression gates: $(tail -1 <<<"$out")"; fi

scripts/test-compat-scripts.sh && ok "compatibility suite scripts pass" || ko "compatibility suite scripts fail"
if out=$(scripts/test-soak-tooling.sh 2>&1); then ok "soak runner: $(tail -1 <<<"$out")"
else grep '^FAIL' <<<"$out"; ko "soak runner: $(tail -1 <<<"$out")"; fi
echo "tooling tests: $pass passed, $fail failed"
(( fail == 0 ))
