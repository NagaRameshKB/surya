# M5 Tier-A CoVe report: GitHub sync, org-defined environments, commit-SHA promotion, rollback

Status: APPROVED 2026-12-12 (Ram, "Approve M5 as recommended"). Design: `docs/milestones/M5-design.md`.
Every answer below comes from a command run on branch `m5/github-environments-promotion` on
2026-12-12, against a real PostgreSQL 16 cluster (`scripts/pg-test.sh`), an in-process NATS
JetStream server, the in-process OIDC issuer (which also plays GitHub Actions' token issuer,
through the same `github.NewVerifier` used in production), the embedded OPA policy and the
Temporal Go SDK test environment.

## Method

Each question states a claim, the command that tries to break it, and the output. A passing
test can pass for the wrong reason, so each claim also has **mutations**: the exact bug that
would break it, applied alone, tested, then reverted (`scripts/mutate-m5.py`). Result:
**25/25 caught**. The first run left 6 survivors (R1, R2, R5, R10, R12, C2) and one mutation
that only "failed" on invalid SQL (R6); each led to a new or stronger test, noted below. The
earlier suites still hold: `mutate-m4.py` 34/34, `mutate-m3.py` 20/20, `mutate-m2.py` 13/13.

`make verify-all GOVULNDB=https://storage.googleapis.com/go-vulndb`: **PASS**. Unit coverage
90.0% after the mutation-driven tests (gate 85%), Rego 51/51 with 100% coverage, gosec and
trivy clean, gitleaks "no leaks found" (tree and history), govulncheck "No vulnerabilities
found", license gate 76 stack components and 93 SBOM components with 0 denied, tooling 32/32,
DAST and the kill-switch benchmark (run p99 4.19 ms, global p99 4.76 ms) pass. `make lint`: ok.

## Q1. Can anyone but GitHub make SURYA record a push?

Claim: no. A push is recorded only for a webhook whose `X-Hub-Signature-256` is a valid
HMAC-SHA256 of the body under the binding's secret, with a fresh delivery id, for the bound
repository id and branch. Every failure is the same 401, so binding ids cannot be probed.

| Evidence | Command | Result |
|---|---|---|
| Unsigned, wrong secret, tenant swap in the URL, unknown binding, non-UUID tenant or binding, 8 MiB body, malformed delivery id, exact replay | `make sec-dast` (`TestReleaseAbuse`) | 401 or 404 for the six forgeries, a 4xx for the 8 MiB body, 400 for the bad delivery id, 409 for the replay; no 5xx and no internals in any reply (hygiene check on every response) |
| Signature parsing and constant-time compare; short secrets refused | `go test ./internal/release/github -run WebhookSignature -v` | PASS |
| Other repo, other branch, deleted ref: accepted (202) but not recorded | `go test ./internal/release -run WebhookRefusals -v` | PASS |
| Mutation G1: HMAC not compared | `scripts/mutate-m5.py G1` | CAUGHT `github_test.go:37: tampered body: <nil>` |

## Q2. Can a bundle reach an environment from anything but the bound release workflow at that exact commit?

Claim: no. The upload needs an Actions OIDC token (RS256, pinned issuer and audience) whose
`repository_id`, `ref`, `ref_protected=true`, `event_name=push` and `job_workflow_ref` match
the binding and whose `sha` is the bundle's commit, and a verified push webhook must already
have reported that commit. The bundle must be for the bound repository id and pack path, pass
pack validation and CODEOWNERS coverage, and a commit's bundle is immutable.

| Evidence | Command | Result |
|---|---|---|
| No token, foreign issuer, `alg: none`, HS256 forgery, wrong audience, expired, other repository id, feature branch, unprotected ref, other workflow, `pull_request_target`, other sha, tenant swap | `make sec-dast` | all 401/404, nothing deployed (dev history has exactly one release afterwards) |
| Never-pushed commit; path traversal (`../../../etc/passwd` with a matching hash); content not matching its hash; not JSON; 40 MiB body; same commit with other content | `make sec-dast`; `go test ./internal/release -run SubmitRefusals -v` | 409 gate; a 4xx (never 401 or 5xx) for each malformed bundle; 409 conflict |
| Rejections are audited with the full reason (`release.bundle_rejected`) while the response stays generic | `go test ./internal/release -run SubmitRefusals` | 6 audited rejections |
| Mutations G2–G5 (unprotected ref, any workflow, other commit, other repository id), R1 (no webhook needed), R2 (other repo or pack path), R3 (token not checked against the binding) | `scripts/mutate-m5.py G2 G3 G4 G5 R1 R2 R3` | 7/7 CAUGHT. R1 and R2 survived the first run; `TestSubmitRefusals` now submits a never-pushed commit and bundles for another repository id and pack path |

Note: the binding matches GitHub's immutable `repository_id`, not the mutable name, so a renamed
repository keeps its binding (design §8).

## Q3. Does promotion move the exact bytes of one digest, and does a tampered row stop it?

Claim: yes. Promotion and rollback name a digest; every materialize re-hashes the stored bytes,
re-checks canonical form and the commit, and verifies the release signature against the
trusted keyring. A mismatch aborts, is audited (`release.verify_failed`), and the environment
keeps its current release. Nothing is rebuilt.

| Evidence | Command | Result |
|---|---|---|
| One byte changed in the stored bundle; key id switched to an untrusted key | `go test ./internal/release -run TamperedBundleNeverMaterializes -v` | 422 / `ErrVerify`; dev keeps the prior prompt; audited once per attempt |
| The digest that reached prod is the digest built from the commit; prod's prompt registry serves that commit's prompt | `make test-int` (`TestReleasePipeline`) | PASS |
| Mutation R10: stored bundle decoded without verification | `scripts/mutate-m5.py R10` | CAUGHT `tamper_test.go:50`. It survived the first run (the byte flip also broke decoding); the test now rolls back to an intact bundle signed under an untrusted key id |
| Mutations R11/R12: tool outside the endpoint allowlist; allowlist as a raw string prefix (`https://h/ops` allowing `https://h/opsx`) | `scripts/mutate-m5.py R11 R12` | CAUGHT (R12 via new `TestAllowsIsPathBounded`) |

## Q4. Can prod receive a digest without a passing eval in testing and N distinct, MFA-backed approvals?

Claim: no. The digest must be the current release of prod's `promote_from` environment (which
must be testing-kind when `eval_required`), with a *passing* eval run for that digest newer
than its latest release there. Then `approvals_required` (≥ 1 in prod) approvers who are not
the requester, each with MFA in prod, within 24 h; the last approval executes it.

| Evidence | Command | Result |
|---|---|---|
| Prod before qa; prod with no eval; with a failed eval; eval for another digest; after a rollback in qa (eval now older than the release); expired promotion | `go test ./internal/release -run 'PromotionGates|EndpointAllowlistAndExpiry' -v` | `ErrGate`/`ErrConflict` each |
| Developer promotes; self-approval; approval without MFA; developer approves; approver from another tenant; double approval | `make sec-dast` | 403, 403, 403, 403, 404, 409 |
| Full path with two approvals, red-team corpus and regression cases run as dry-run agent runs | `make test-int` (`TestReleasePipeline`); `go test ./internal/release/eval -v` | PASS; 8/8 red-team probes caught, 2/2 benign allowed |
| Mutations R4–R8, P1 (policy self-approval), E2 (eval fed by a non-testing env) | `scripts/mutate-m5.py R4 R5 R6 R7 R8 P1 E2` | 7/7 CAUGHT. R5 survived the first run (no failed-eval case) and R6's first form was invalid SQL; both now have tests |

## Q5. Is rollback one call, exact, and limited to what that environment ran before?

Claim: yes. `POST /v1/releases/rollback {digest}` by a release manager (MFA in prod) re-materializes
a digest from this environment's own history; afterwards the LLM gateway's prompt registry
serves the earlier commit's prompt (same SHA-256, same commit). A digest released elsewhere,
or never, is 404.

| Evidence | Command | Result |
|---|---|---|
| Prod v2 → rollback → v1 prompt text, SHA-256 and commit served | `make test-int` | PASS |
| Rollback to an unknown digest; prod rollback to a digest only qa has run; malformed digest | `make sec-dast` | 404, 404, 400 |
| Mutation R9: rollback accepts any stored bundle | `scripts/mutate-m5.py R9` | CAUGHT `release_attacks_test.go:163: rollback prod to qa-only: 200` |

## Q6. Can one tenant or environment see or change another's releases?

Claim: no. Bindings, deliveries, pushes and bundles are tenant-scoped; history, promotions,
approvals and eval runs are environment-scoped; all FORCE RLS, insert-only for `surya_app`
except a promotion's status.

| Evidence | Command | Result |
|---|---|---|
| Each M5 table isolated by tenant and environment as `surya_app`; UPDATE/DELETE refused; checks hold | `make test-rls` (`TestM5TablesIsolated`, `TestM5InsertOnlyAndChecks`) | PASS |
| Globex lists bindings, releases, promotions and environments; a globex token naming acme's prod env id | `make sec-dast` | no acme id, digest or binding in any response |
| Mutation E1: prod may feed a non-prod environment | `scripts/mutate-m5.py E1` | CAUGHT |

## Q7. Does each environment really carry its own configuration (Rule 26)?

Claim: partly, and this is the main gap to judge. Enforced per environment: MCP endpoint
allowlist (a release with a tool outside it is refused; tools absent from a release are
quarantined), monthly FinOps budget (written to `llm_budgets`, enforced by the M2 gateway), the
promotion gate, `requires_approval_for_write` in prod, environment-scoped RLS, and per-env
budgets and leases from M1–M4. Stored but **not yet enforced**: `policy_profile` and
`secret_backend` are validated names only, and `per_run_budget_micro_usd` is stored.

| Evidence | Command | Result |
|---|---|---|
| Environment create/update, kind immutability, ≤ 16 per tenant, acyclic graph, budget upsert | `go test ./internal/envmgr -v` | PASS (coverage 93.2%) |
| Mutation E3: kind may change | `scripts/mutate-m5.py E3` | CAUGHT |

## Q8. Are the M4 carry-overs real?

| Claim | Command | Result |
|---|---|---|
| A global halt cancels every open AgentRun (listed from Temporal with tenant/env memo) | `go test ./internal/killswitch -run Enforcer`; `go test ./internal/orchestrator -run OpenRuns` | PASS; mutation C1 CAUGHT |
| Sandbox pods and network policies are deleted through the cluster API; names are DNS-1123-checked | `go test ./internal/sandbox -run Kube` | PASS (94.7%); mutation C3 CAUGHT (`../../secrets/x` refused) |
| Outbound A2A: risk-gated, governed, audited first, RFC 8693 token exchange, peer card signed by a key pinned in the signed manifest, output tainted | `scripts/pg-test.sh go test ./internal/mcpgw -run A2A -v` | PASS; mutation C2 CAUGHT (it survived the first run only because the selector lacked the PostgreSQL wrapper and skipped) |

## Known gaps (for the approval decision)

1. `policy_profile` and `secret_backend` are names only; per-environment OPA bundles and secret
   backends need the M6 operator surface or a follow-up. `per_run_budget` is stored, not enforced.
2. MCP server credentials per environment are still `none` only (an M3 note expected M5).
3. Branch protection and CODEOWNERS reviews are enforced by GitHub; SURYA checks
   `ref_protected` and that CODEOWNERS covers every governed path, not who reviewed.
4. One webhook secret per binding, referenced by environment-variable name.
5. Rollback does not re-run evals in the target (it already passed that gate); promoting a
   rolled-back digest onward needs a fresh eval.
6. An EvalRun for a digest that stops being current is refused at preparation, not recorded.
