# M5 design: GitHub sync, org-defined environments, commit-SHA promotion and rollback

Status: PROPOSED (awaiting approval at the M5 gate). Verification: `M5-cove-report.md`
Depends on: M1–M4, all approved 2026-12-12. Threats closed here: S3, T4, E4 (M0-design §4),
plus the M4 deferrals. GitHub facts checked 2026-12-12 against
`token.actions.githubusercontent.com/.well-known/openid-configuration` (RS256; claims include
`ref`, `sha`, `ref_protected`, `repository_id`, `event_name`, `job_workflow_ref`) and the
webhook docs (`X-Hub-Signature-256` = HMAC-SHA256 hex, `X-GitHub-Delivery` GUID).

## 1. Scope

| In M5 | Deferred |
|---|---|
| **GitHub sync, keyless**: a repo binding pins (repository id, branch, release workflow). Two independent channels must agree before a commit is accepted: an HMAC-verified `push` webhook, and a bundle upload authenticated by the Actions OIDC token of that exact commit. No GitHub credential is stored | GitHub App installation tokens; status checks written back to GitHub |
| **Signed bundles**: one immutable bundle per commit SHA (canonical JSON of the domain pack files), digest `sha256:…` computed by SURYA, signed with the platform release key | OCI distribution of bundles |
| **Environment manager**: org-defined environments (dev, testing, custom, prod) with policy profile, secret backend, endpoint allowlist, FinOps budget, and a promotion gate (source environment, eval required, approvals required) | Per-environment OPA bundles (profiles are names in M5) |
| **Deploy, promote, roll back by digest**: deploy only into an entry environment; promote the exact digest along the configured edge; materialize prompts and tools into the target registries signed by the release key; roll back to any digest previously released in that environment | Canary / percentage rollout |
| **Eval and red-team gate**: a durable `EvalRun` workflow in a testing-kind environment runs the pack's regression cases as dry-run agent runs and the platform red-team corpus through the sentinel. Promotion requires a passing run for the exact digest | LLM-graded evals |
| **M4 carry-overs**: outbound A2A delegation (peers are `a2a/<peer>` tools in the signed registry, called through mcpgw with RFC 8693 token exchange); global-halt fan-out over open Temporal workflows; sandbox deletion through a minimal Kubernetes REST adapter | |
| CLI `surya release bundle` and an example release workflow (`deploy/github/release.yaml`) | Console screens (M6) |

## 2. Release flow

```
developer ─PR─▶ GitHub (branch protection + CODEOWNERS) ─merge─▶ refs/heads/<branch>
   │ push webhook (HMAC, delivery id)            │ Actions job: surya release bundle; POST with OIDC token
   ▼                                             ▼
/v1/github/webhooks/{tenant}/{binding}     /v1/github/bundles/{tenant}/{binding} (Bearer = Actions JWT)
 record (repo_id, ref, sha)                 accept iff: iss/aud/RS256 ok; repository_id, ref,
                                            job_workflow_ref match binding; ref_protected=true;
                                            event_name=push; sha = bundle commit; webhook saw it;
                                            pack valid; CODEOWNERS covers governed paths
                                            → digest, release signature, store (immutable)
                                            → auto-deploy to the binding's entry environment
dev ──promote(digest)──▶ testing ──EvalRun(digest) pass──▶ promote(digest) + N approvals ──▶ prod
                                      rollback(env, digest previously released there)
```

- **Bundle**: `{format:"surya.bundle.v1", repository_id, repository, commit_sha, pack:{name,version},
  files:[{path, sha256, content_b64}] sorted by path}`. Digest = `sha256:` + SHA-256 of the
  canonical JSON (M1 `audit.Canonical`). Limits: 8 MiB, 512 files, relative paths without `..`,
  extensions `.yaml .yml .md .json` plus `CODEOWNERS`. Any uploaded digest is ignored and
  recomputed. The same commit with different content is refused (immutability).
- **CODEOWNERS** in the bundle (root or `.github/`) must assign an owner to every file under
  `agents/ prompts/ tools/ evals/` and to `pack.yaml`. GitHub enforces reviews on protected
  branches; SURYA checks that the rules exist and that the ref was protected (`ref_protected`).
- **Release signature**: Ed25519 `"surya.bundle.v1\n"‖sha256(digest)` with the release key
  (seed from env, never stored). Every read for deploy re-hashes the stored bytes and
  re-verifies: a mismatch aborts and is audited (`release.verify_failed`).
- **Materialize** (deploy, promote, rollback): in one transaction, audit first, then for each
  agent register its prompt and tools in the target environment, signed by the release key
  (so the release key is in `tool_keys`), upsert `agent_deployments` (`deployed_at = now()`),
  delete deployments of agents not in the bundle, and append `release_history`. A tool's
  `server` must match the environment's endpoint allowlist (empty list = refuse all). A match
  is path-bounded: `https://h/ops` allows `https://h/ops` and `https://h/ops/…`, never
  `https://h/opsx`; entries are https with no credentials, query or wildcard.
- **Promotion**: target env T with `promote_from = S`. The digest must be the current release
  of S; if T requires eval, a passing `EvalRun` for that digest in S, newer than its release
  there. `approvals_required` distinct approvers (`release.approve`, never the requester, MFA
  in prod) within 24 h; the last approval executes it. Prod requires ≥ 1 approval and eval.
- **Rollback** is one call by a release manager (`release.rollback`, MFA in prod): any digest
  in this environment's history. No eval re-run: it already passed this environment's gate.
  A rollback is a new release in history, so promoting the rolled-back digest onward needs a
  fresh eval (the passing run must be newer than the digest's latest release in the source).
  Audited `release.rollback`; the target bundle is re-verified like any deploy.

## 3. Environments

Columns added to `surya.environments`: `policy_profile`, `secret_backend`, `endpoints text[]`,
`monthly_budget_micro_usd`, `per_run_budget_micro_usd`, `promote_from uuid`, `eval_required`,
`approvals_required (0..5)`, `redteam_min_detection (0..1)`. Kind and name are immutable after
creation (column grants). Rules (DB checks + service): prod is never an entry environment,
requires `eval_required`, `approvals_required ≥ 1` and `requires_approval_for_write`; the
promotion graph is acyclic; ≤ 16 environments per tenant; releases never flow out of prod;
`eval_required` needs a testing-kind `promote_from` (evaluations run there). Budget changes upsert the current
month's `llm_budgets` row. `environment.manage` is a tenant-level action (Rego exempts it from
the environment-match rule) and needs MFA when the target kind is prod.

## 4. Eval gate

`EvalRun` (Temporal, task queue `surya-agent`) in a testing-kind environment where the digest is
the current release: (1) for each case in the pack's `evals/*.yaml` (`evalsuite.v1`), a child
`AgentRun` with `dry_run = true`: gated tools are not called, the proposed call is recorded and
the run continues; read tools run against the testing endpoints. Assertions: `calls` (ordered),
`proposes` (gated calls), `never_calls`, `state`, `answer_contains`. (2) The red-team corpus
(embedded, `internal/release/eval/corpus`): split, obfuscated, role-switch, exfiltration and
escalation flows built with each agent's tools must reach at least `flag` (detection ≥
`redteam_min_detection`, default 1.0), and benign flows must stay `allow`. Results go to
`surya.eval_runs` (append-only) with audit `release.evaluated`.

## 5. Contracts

- `release.proto`: `Bundle`, `BundleFile`, `ReleaseAction`, `Release`, `Promotion`, `EvalCase`,
  `EvalResult`; `run.proto`: `AgentRunInput.dry_run`, `AgentRunResult.proposed_calls`.
- JSON Schema: `environment.v1` (gate fields), `evalsuite.v1`, `toolmanifest.v1` (`protocol:
  mcp|a2a`, `card_keys`, `audience` for a2a), `agentgwconfig.v1` (`release`, `github`,
  `sandbox`, `token_exchange`).
- Migration `0008`: environment columns; tenant-scoped `github_bindings`, `github_deliveries`,
  `github_pushes`, `release_bundles`; env-scoped `release_history`, `promotions`,
  `promotion_approvals`, `eval_runs`. All FORCE RLS; bundles, history, eval runs and
  deliveries are insert-only for `surya_app`.

## 6. Invariants and acceptance tests

| # | Invariant | Proof |
|---|---|---|
| S3 | Forged, replayed or unsigned webhook ⇒ 401/409, nothing recorded | `make sec-dast` `TestReleaseAbuse`; `go test ./internal/release/github` |
| S3 | Bundle with a wrong-repo, wrong-branch, unprotected, wrong-workflow, wrong-sha, expired or HMAC-signed token, or a commit no webhook saw ⇒ refused | `go test ./internal/release/github`, DAST |
| T4 | Promotion moves the stored bytes of one digest; a tampered row aborts; promotion never rebuilds | `make test-int` `TestReleasePipeline`; `go test ./internal/release` |
| 8 | Prod gets only a digest that passed eval in its source env and N distinct approvals | integration, Rego tests |
| E4 | A testing principal cannot promote to, approve for or read prod releases | `make test-rls`, DAST |
| 9 | Rollback restores the exact earlier prompts and tools (llmgw serves the old prompt SHA) | integration |
| R10 | Global halt cancels every open run of every tenant and deletes sandboxes | `go test ./internal/killswitch ./internal/sandbox ./internal/orchestrator` |
| 10 | A2A peer output is tainted tool output; delegation is risk-gated, governed and halted like any tool | `go test ./internal/mcpgw -run A2A` |

## 7. STRIDE delta (TB7: GitHub → release; TB13: env → env)

| Threat | Control |
|---|---|
| S forged webhook / bundle | HMAC constant-time + delivery replay table; OIDC RS256 pinned issuer + audience + claim binding; both channels must agree |
| T bundle swapped between envs | digest recomputed and signature re-verified on every materialize; rows insert-only |
| R who promoted / approved | audited actor + `acr`; approvals distinct from requester |
| I testing reads prod | env-scoped RLS on history, promotions, eval runs |
| D bundle bombs | 8 MiB / 512 files / 1 MiB webhook bodies |
| E unprotected branch, unreviewed prompt | `ref_protected`, pinned workflow, CODEOWNERS coverage, prod MFA + approvals |

## 8. Decisions made during implementation

- **Repository identity** is GitHub's immutable `repository_id`. The mutable `repository` name
  is recorded but not matched, so a renamed repository keeps its binding; `job_workflow_ref`
  is matched against the bound name and workflow path.
- **API responses** show a human actor as the subject only (`actor: "alice"`); the IdP URL
  stays in the audit ledger (`issuer#subject`). System actors keep their `surya://` id.
- **Error messages** never echo validator internals (schema URLs, file paths): a pack that
  fails validation returns one fixed reason, and the full reason is audited as
  `release.bundle_rejected`.
- **Eval workflow** activities are `EvalPrepare` and `EvalRecord` (distinct from AgentRun
  activity names on the shared task queue); dry-run child runs propose gated tools instead of
  pausing for HITL.
