#!/usr/bin/env bash
# Falsification tests for the regression gates (docs/design/regression-gates.md); run by
# scripts/test-tooling.sh. Each case makes one known-bad change and expects the gate to fail.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
# The sandbox gates must judge only the sandbox: in CI, GITHUB_EVENT_PATH would let the real
# PR description (a stated "Regression-Test:" reason) excuse the deliberately untested changes.
unset GITHUB_EVENT_PATH
pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
ko() { echo "FAIL $1"; fail=$((fail + 1)); }
expect() { # <want: pass|fail> <desc> <command...>; VERBOSE=1 shows why a gate failed
  local want="$1" desc="$2" out rc; shift 2
  out="$("$@" 2>&1)"; rc=$?
  [[ -n "${VERBOSE:-}" ]] && { grep -E '^FAIL' <<<"$out" | head -2 | sed 's/^/     | /'; }
  if (( rc == 0 )); then [[ $want == pass ]] && ok "$desc" || ko "$desc (passed)"
  else [[ $want == fail ]] && ok "$desc" || ko "$desc (failed: $(grep -E '^FAIL' <<<"$out" | head -1))"; fi
}
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "== suites of completed milestones cannot vanish"
mkdir -p "$tmp/empty"
expect fail "empty suite of completed M6 fails" scripts/suite.sh demo M6 "$tmp/empty" true
expect pass "empty suite of a future milestone stays PENDING" scripts/suite.sh demo M9 "$tmp/empty" true
expect fail "empty coverage profile fails the global gate" scripts/coverage-gate.sh "$tmp/empty/none.out" 85

echo "== per-package coverage floors"
P=github.com/NagaRameshKB/surya
prof() { { echo "mode: atomic"; for l in "$@"; do echo "$l"; done; } > "$tmp/c.out"; }
printf '# floors\n%s/internal/a 90\n%s/internal/b 80 3\n' "$P" "$P" > "$tmp/floors"
prof "$P/internal/a/a.go:1.1,2.2 90 1" "$P/internal/a/a.go:3.1,4.2 10 0" "$P/internal/b/b.go:1.1,2.2 1 1"
expect pass "packages at their floors pass" scripts/coverage-packages.sh "$tmp/c.out" "$tmp/floors"
prof "$P/internal/a/a.go:1.1,2.2 88 1" "$P/internal/a/a.go:3.1,4.2 12 0" "$P/internal/b/b.go:1.1,2.2 1 1"
expect fail "a 2-point drop below a floor fails" scripts/coverage-packages.sh "$tmp/c.out" "$tmp/floors"
prof "$P/internal/a/a.go:1.1,2.2 90 1" "$P/internal/a/a.go:3.1,4.2 10 0" "$P/internal/b/b.go:1.1,2.2 78 1" "$P/internal/b/b.go:3.1,4.2 22 0"
expect pass "a drop inside a package's measured noise band passes" scripts/coverage-packages.sh "$tmp/c.out" "$tmp/floors"
prof "$P/internal/a/a.go:1.1,2.2 90 1" "$P/internal/a/a.go:3.1,4.2 10 0" "$P/internal/b/b.go:1.1,2.2 1 1" "$P/internal/n/n.go:1.1,2.2 5 0"
expect fail "a new package with no tests (0%) fails" scripts/coverage-packages.sh "$tmp/c.out" "$tmp/floors"
prof "$P/internal/a/a.go:1.1,2.2 90 1" "$P/internal/a/a.go:3.1,4.2 10 0" "$P/internal/b/b.go:1.1,2.2 1 1" "$P/internal/n/n.go:1.1,2.2 9 1"
expect fail "a new package must commit its floor" scripts/coverage-packages.sh "$tmp/c.out" "$tmp/floors"
scripts/coverage-packages.sh --update "$tmp/c.out" "$tmp/floors" >/dev/null 2>&1
expect pass "make coverage-floors records the new package" scripts/coverage-packages.sh "$tmp/c.out" "$tmp/floors"
prof "$P/internal/a/a.go:1.1,2.2 50 1" "$P/internal/a/a.go:3.1,4.2 50 0" "$P/internal/b/b.go:1.1,2.2 1 1" "$P/internal/n/n.go:1.1,2.2 9 1"
scripts/coverage-packages.sh --update "$tmp/c.out" "$tmp/floors" >/dev/null 2>&1
grep -qx "$P/internal/a 90" "$tmp/floors" && ok "updating floors never lowers one" || ko "updating floors lowered a floor"
grep -qx "$P/internal/b 100 3" "$tmp/floors" && ok "updating floors keeps the noise band" || ko "noise band lost"

echo "== every component is registered with its suites"
r="$tmp/comp"
mkdir -p "$r/scripts" "$r/deploy/compose" "$r/policy" "$r/cmd" "$r/internal"
cp -r scripts/check-components.sh scripts/base-ref.sh "$r/scripts/"
cp -r test "$r/" && cp deploy/compose/compose.yaml deploy/compose/compose.quickstart.yaml "$r/deploy/compose/" && cp -r policy/rego "$r/policy/"
for d in cmd/*/ internal/*/; do mkdir -p "$r/$d"; done
export COMPONENTS_BASE_JSON="$root/test/components.json"
expect pass "the registry as committed passes" "$r/scripts/check-components.sh" "$r"
mkdir "$r/internal/newmod"
expect fail "a new internal module without an entry fails" "$r/scripts/check-components.sh" "$r"
jq '.modules.newmod = {"gap": "will test later, honestly"}' test/components.json > "$r/test/components.json"
expect fail "a new module cannot start as a gap" "$r/scripts/check-components.sh" "$r"
jq '.modules.newmod = {"chaos": ["TestDoesNotExist"]}' test/components.json > "$r/test/components.json"
expect fail "a named suite test must exist" "$r/scripts/check-components.sh" "$r"
jq '.modules.newmod = {"chaos": ["TestNATSOutageHaltsToolCalls"]}' test/components.json > "$r/test/components.json"
expect pass "a new module naming a real suite test passes" "$r/scripts/check-components.sh" "$r"
rmdir "$r/internal/newmod" && cp test/components.json "$r/test/"
jq '.modules.agentgw = {"gap": "x"}' test/components.json > "$r/test/components.json"
expect fail "a covered module cannot be turned into a gap" "$r/scripts/check-components.sh" "$r"
cp test/components.json "$r/test/"
awk '/^volumes:|^networks:/ && !m { print "  redis:"; print "    image: redis:8"; m = 1 } { print }' deploy/compose/compose.yaml > "$r/deploy/compose/compose.yaml"
expect fail "a new third-party service without a chaos test fails" "$r/scripts/check-components.sh" "$r"
cp deploy/compose/compose.yaml "$r/deploy/compose/"
mkdir "$r/cmd/surya-newgw"
awk '/^volumes:|^networks:/ && !m { print "  surya-newgw:"; print "    image: ${SURYA_REGISTRY:-x}/surya-newgw:dev"; m = 1 } { print }' deploy/compose/compose.yaml > "$r/deploy/compose/compose.yaml"
jq '.binaries["surya-newgw"] = {"dast": ["TestAuthenticationAttacks"]}' test/components.json > "$r/test/components.json"
expect fail "a new gateway service needs chaos as well as DAST tests" "$r/scripts/check-components.sh" "$r"
rmdir "$r/cmd/surya-newgw" && cp deploy/compose/compose.yaml "$r/deploy/compose/" && cp test/components.json "$r/test/"
printf '  keycloak:\n    image: quay.io/keycloak/keycloak:26@sha256:0\n' >> "$r/deploy/compose/compose.quickstart.yaml"
expect fail "a new quick-start service without a quickstart outage test fails" "$r/scripts/check-components.sh" "$r"
cp deploy/compose/compose.quickstart.yaml "$r/deploy/compose/"
jq 'del(.binaries["surya-demo"].quickstart)' test/components.json > "$r/test/components.json"
expect fail "a binary the quick start runs needs quickstart tests" "$r/scripts/check-components.sh" "$r"
cp test/components.json "$r/test/"
echo 'package surya.newpolicy' > "$r/policy/rego/surya/new.rego"
expect fail "a Rego policy without a _test.rego fails" "$r/scripts/check-components.sh" "$r"
unset COMPONENTS_BASE_JSON

echo "== ratchets against the base branch"
g="$tmp/ratchet"
mkdir -p "$g/scripts" "$g/internal/x" "$g/internal/release/eval" "$g/test/chaos"
cp scripts/check-ratchets.sh scripts/base-ref.sh "$g/scripts/"
echo 'package x' > "$g/internal/x/x.go"
printf '%s/internal/x 90\n' "$P" > "$g/scripts/coverage-floors.txt"
echo '[{"name":"probe-a"},{"name":"probe-b"}]' > "$g/internal/release/eval/corpus.json"
printf 'package chaos\nfunc TestOutageA(t *T) {}\nfunc TestOutageB(t *T) {}\n' > "$g/test/chaos/c_test.go"
mkdir -p "$g/test/sdk" && printf 'def test_a():\n    pass\n\n\ndef test_b():\n    pass\n' > "$g/test/sdk/test_q.py"
G() { git -C "$g" -c user.name=t -c user.email=t@t "$@"; }
G init -q && G add -A && G commit -qm base && b0="$(G rev-parse HEAD)"
run() { (cd "$g" && BASE_REF="$b0" GITHUB_EVENT_PATH= scripts/check-ratchets.sh); }
change() { G reset -q --hard "$b0"; "$@"; G add -A; G commit -qm "${MSG:-change}"; }
change sh -c "echo '// fix' >> '$g/internal/x/x.go'"
expect fail "a product change with no test change fails" run
MSG=$'refactor\n\nRegression-Test: none - pure rename, behaviour covered by x_test' change sh -c "echo '// fix' >> '$g/internal/x/x.go'"
expect pass "a stated reason lets a product-only change through" run
MSG=$'x\n\nRegression-Test: <reason>' change sh -c "echo '// fix' >> '$g/internal/x/x.go'"
expect fail "the template placeholder is not a reason" run
change sh -c "echo '// fix' >> '$g/internal/x/x.go'; echo 'package x' > '$g/internal/x/x_test.go'"
expect pass "a product change with a new test passes" run
change sed -i 's/ 90$/ 80/' "$g/scripts/coverage-floors.txt"
expect fail "a lowered coverage floor fails" run
change sh -c "echo '[{\"name\":\"probe-a\"}]' > '$g/internal/release/eval/corpus.json'"
expect fail "removing an eval probe fails" run
change sed -i '/TestOutageB/d' "$g/test/chaos/c_test.go"
expect fail "deleting a chaos test fails" run
MSG=$'merge suites\n\nTests-Removed: TestOutageB folded into TestOutageA' change sed -i '/TestOutageB/d' "$g/test/chaos/c_test.go"
expect pass "a stated test removal passes" run
change sed -i '/def test_b/,$d' "$g/test/sdk/test_q.py"
expect fail "deleting a Python suite test fails" run
change sh -c "printf 'def test_c():\\n    pass\\n' >> '$g/test/sdk/test_q.py'"
expect pass "adding a Python suite test passes" run
change sh -c "mkdir -p '$g/test/newsuite' && printf 'package newsuite\\nfunc TestNew(t *T) {}\\n' > '$g/test/newsuite/n_test.go'"
expect pass "a new suite directory absent from the base passes" run

echo "== Claude Code Stop hook makes the tests part of finishing"
mkdir -p "$g/.claude/hooks" && cp .claude/hooks/stop-regression-gate.sh "$g/.claude/hooks/"
printf '#!/usr/bin/env bash\nexit 0\n' > "$g/scripts/check-components.sh" && chmod +x "$g/scripts/check-components.sh"
G reset -q --hard "$b0"
G add -A && G commit -qm hook && b0="$(G rev-parse HEAD)"
stop() { (cd "$g" && BASE_REF="$b0" CLAUDE_PROJECT_DIR="$g" .claude/hooks/stop-regression-gate.sh <<<"{\"stop_hook_active\":$1}" >/dev/null 2>&1); }
expect pass "no changes: the session may end" stop false
echo '// fix' >> "$g/internal/x/x.go"
stop false; [[ $? == 2 ]] && ok "uncommitted code without a test blocks the end of the session" || ko "Stop hook did not block untested code"
expect pass "a second stop is let through (no loop; CI still blocks)" stop true
echo 'package x' > "$g/internal/x/x_test.go"
expect pass "an untracked new test satisfies the hook" stop false
G checkout -q -- . && rm -f "$g/internal/x/x_test.go"

echo "regression gate tests: $pass passed, $fail failed"
(( fail == 0 ))
