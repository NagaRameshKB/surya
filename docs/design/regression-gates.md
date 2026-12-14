# Design: regression gates (post-M6)

Status: PROPOSED. Requested by Ram on 2026-12-14 ("are we ensuring any new functionality adds
new tests to detect regressions? Any new components get added to chaos tests?"). Delivered as
one PR; the PR review is the approval gate.

## Problem: what CI enforced before this change

| Area | Enforced by CI | Only convention |
|---|---|---|
| Go coverage | One **global** >= 85% total over `internal/`, `contracts/`, `cmd/` | Per package. A new package with 0% tests passed as long as the total stayed above 85% (it was 89.6%, so roughly 4 points of untested code could land) |
| Rego | 100% coverage over all policies, so an untested rule fails | A sibling `_test.rego` |
| Chaos | The four outages (NATS, PostgreSQL, Temporal, IdP) **against surya-agentgw** | Anything new. surya-gw had **no** chaos test, and nothing tied a new service, dependency or module to the suite |
| Red-team / eval | Every corpus probe must be caught; the reference-pack test pins the count at 10 | Removing a probe from the corpus and updating the count passed |
| DAST | Existing attacks on both gateways | Any attack for a new route, tool or gateway |
| Suites | `scripts/suite.sh` fails a suite that exists and fails | A deleted suite directory turned into `PENDING(Mx)` and **passed** |
| New tests with new code | Nothing | Everything: a PR could change behaviour with no test |
| RLS on new tables | Catalog test (every tenant table) | Nothing missing |
| MCP tools | Risk comes from the signed registry; DAST proves annotations cannot downgrade it; red-team binds every probe to every agent's tools | A per-tool hook does not exist and is not needed: gating is generic |

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | **Per-package coverage floors** in `scripts/coverage-floors.txt`, checked after the global gate (`scripts/coverage-packages.sh`, in `make test-unit`). A listed package may not fall below its floor; a new package needs >= 85% on its own **and** a committed floor; a package without tests shows 0% and fails | Closes the dilution gap. The global gate is unchanged |
| 2 | Floors are whole percentages from the **lower** of two full runs, with a noise band (1 point by default; `internal/sandbox` 3, measured at 92.0% and 94.7% on two runs). `make coverage-floors` only raises floors; `check-ratchets` fails if one is lowered | Timing-dependent code varied by up to 2.7 points between identical runs; a strict floor would flake, and flakes need a root cause, not a retry |
| 3 | **`test/components.json`** maps every third-party compose service (plus the IdP), every `cmd/` binary and every `internal/` module to named suite tests. `scripts/check-components.sh` fails on a missing entry or a test name that does not exist. A dependency needs chaos tests; a binary that runs as a compose service needs chaos **and** DAST tests; a module needs at least one out-of-unit suite test | "New component in the chaos suite" becomes a build failure instead of a convention, with the list reviewable in one file (CODEOWNERS owns `/test/`) |
| 4 | Honest debt: an entry may be a `gap` with a reason **only if it is already a gap on the base branch**. New components cannot start as gaps; a covered component cannot become one. Recorded today: governor, sandbox, tlspolicy | Gaps can be closed, never added. The bootstrap PR is the only one that records gaps (the base has no registry) |
| 5 | **surya-gw chaos tests** (`test/chaos/llmgw_*_test.go`): PostgreSQL outage (no model call without its `llm.invoke` audit record; audit chain intact), NATS outage (calls refused), model provider outage (503 and resets reported as errors; short outage recovers; the open breaker stops calling the provider and refuses during cooldown, never answers) | Closes the largest real gap found: the LLM gateway had no outage tests |
| 6 | **`scripts/check-ratchets.sh`** against the merge base: (a) a change to product code (Go, Rego, console source, guard scripts) must change a test, unless the PR states `Regression-Test: none - <reason>` in a commit or the PR description; (b) floors only rise; (c) eval corpora (`**/corpus.json`, pack `evals/*.yaml`) never lose a named case; (d) out-of-unit suites never lose a test function unless `Tests-Removed: <reason>` is stated | A reviewer sees every exception as a written reason, and nothing is removed silently. Picks up the detection-eval corpus (PR 27) automatically |
| 7 | `scripts/suite.sh` fails when a suite for a completed milestone (M0–M6) has no tests; `scripts/coverage-gate.sh` fails on an empty profile | Both were `PENDING` passes, correct before M6, a loophole after it |
| 8 | Every new `.rego` needs a sibling `_test.rego` (in `check-components`) | Makes the test file explicit, on top of the 100% coverage gate |
| 10 | **Default behaviour for agents**: a repo skill (`.claude/skills/regression-tests/SKILL.md`) maps each kind of change to the tests it needs, and a Claude Code **Stop hook** (`.claude/hooks/stop-regression-gate.sh`) runs the fast gates on the working tree before a session ends; a failure is sent back so the agent writes the tests. A second stop in a row is let through so a session cannot loop; CI's required check still blocks the merge | Writing the tests becomes part of finishing the work, not something CI catches afterwards |
| 9 | `.github/pull_request_template.md` checklist; CLAUDE.md non-negotiable; `make check-tests` in `verify-all` and CI | The checklist covers what scripts cannot judge (does the test fail without the change?) |

## What these gates cannot prove

- That a new test would fail without the change. The PR template asks for its name; the
  milestone mutation scripts (`scripts/mutate-m*.py`) remain the way to prove it for a gate.
- That a named suite test exercises the component well; the registry makes the choice
  visible to review, nothing more.
- A `Regression-Test:` reason can be wrong. It is printed in the CI log for the reviewer.

## Threats (STRIDE delta)

None at runtime: this changes CI and test code only. Tampering with the gates themselves is
covered by CODEOWNERS (`/scripts/`, `/test/`, `/.github/`, `Makefile`) and by
`scripts/test-regression-gates.sh`, which proves each gate fails on a known-bad change.

## Verification

- `scripts/test-regression-gates.sh`: 32 falsification cases (incl. the Stop hook) (run by `make test-tooling`).
- `make check-tests` passes on this branch; `make test-chaos` passes with the 3 new tests.
- `scripts/coverage-packages.sh` passes on two independent full `make test-unit` profiles.
