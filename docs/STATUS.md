# SURYA status

Read at the start of every session and update at the end (see `CLAUDE.md`). Newest first
within each section. Last updated: 2026-12-30.

## In flight

- **Agent registration (v0.2, all six phases):** design approved 2026-12-23
  (`docs/design/agent-registration.md`, PR #105). Phase 1 merged (PR #106): owner, purpose, tools, budget
  and limits in `agent.v1`, signed records in `internal/registry/agents` (migration 0017), a release
  replaces only its own pack, console page "Agents". Phase 2 in several PRs. 2a merged (PR #109):
  logins per external agent (`agent_logins`, migration 0018), `agent_registration` `report` /
  `required` per environment, unregistered callers refused, `agent_runtime` tokens refused. 2b merged
  (PR #111): recorded tools only, run id and reviewed version required, offered functions
  checked. 2c merged (PR #112): each agent's own month and run budget, `max_run_minutes` and
  `max_tool_calls` end a run, `PUT /v1/agents/{name}/budget` lowers a month (migration 0019).
  2d merged (PR #113): `requires` in `domainpack.v1` for tools of other packs, refused after a change, affected agents
  shown to the owner. 2e merged (PR #115): console
  list of logins without a registered agent, with a draft record (migration 0020). 3a merged (PR #119):
  off switch per agent (`POST /v1/halts/agents/{name}`, bucket `surya_halt_agents`), resumed only by
  a second person. 3b merged (PR #121): `launch` on `POST /v1/runs`, launcher and
  operators cannot decide the agent's approvals (migration 0021). Phase 4a merged (PR #123): security
  review of production releases, rejection (role `security_reviewer`, migration 0022). 4b merged (PR #123): yearly renewal,
  `prod` refuses new runs of agents without a review in force. 4c merged (PR #125): external agents are evaluated with
  one ticket per case, graded from what the gateways saw (migration 0023). 4d merged (PR #125): `inject` in
  evaluation cases, and two planted instructions for every agent that can write. Phase 5 merged (PR #126): the
  sentinel scores every tool call of external agents' runs and stops a hijacked one
  (`internal/sentinel/supervise`, migration 0024). Long runs have their own detection corpus (9 of 10 attacks
  caught, 1 of 13 legitimate runs held up); model answers count; three hijacked runs in an hour stop the agent. Phase 6 merged (PR #128):
  registration form, agent budgets and environment settings in the console.
- **Launch tokens:** approved and built 2026-12-28 (`docs/design/launch-proof.md`): who launched a run is
  proven by a token with an audience of its own (`oidc.launch_audience`), which is no login anywhere. A
  person's login token is refused as proof.
- **OSS-04 compatibility suite (#41):** design approved 2026-12-22
  (`docs/design/compatibility-suite.md`): OpenAI, Gemini and Anthropic capped at $20 a month each,
  plus keyless Ollama. PRs A, B and C built (PR #96):
  `max_tokens_field`, `effort`, `tool_call_signatures` and `thinking: always` per model, a router
  that skips models refusing a forced tool choice, `x-mcp-header` arguments sent as `Mcp-Param-*`,
  and opt-in MCP 2025-11-25 servers (`mcp_servers[].protocol`, one session per call). The nightly
  suite is `test/compat` + `.github/workflows/compat.yml` (runbook `docs/runbooks/compatibility.md`):
  all hosted models, Ollama and ten MCP servers pass on main since 2026-12-23. The first runs found
  that models priced at 0 (the shipped Ollama configs) got HTTP 503; fixed (PR #108). vLLM
  (PR #114) runs without a GPU or AWS on a GitHub runner, with float32 on CPUs without AVX-512.
  Each MCP server is tested behind its own gateway, because an environment's allowed URLs are cached for
  10 s; `TestSelfCheckDiscovery` covers that on every PR.
  Every row passed on main on 2026-12-24; #41 closed.
- **MCP servers from the console:** design approved 2026-12-24 (`docs/design/mcp-server-requests.md`:
  request, second-person approval, no restart; tools stay in Git). Part A (allowed URLs checked on every
  call) in v0.2, in review; parts B to D in v0.3, after agent registration phase 4.
- **Business vocabulary (v0.3):** design approved 2026-12-25 (`docs/design/business-vocabulary.md`,
  PR #127), not started: packs name what tools act on, rules on those values only tighten, approvers read business
  words. Found while designing: `policies/*.rego` listed in a pack are accepted but never loaded.
- **OSS-07 sentinel false positives (#44):** design proposed in
  `docs/design/sentinel-false-positives.md`, waiting for approval. A new call order now weighs
  by the risk of the call it leads to (0.05 into a read); corpus grown to 27 attacks and 37
  legitimate runs. Baselines: 22/27 caught (none lost), 3/37 flagged (was 4/18). The three left
  are look-alikes of attacks at flow level, so the 1-in-18 target is not met. Ram decided
  2026-12-18: ship at 3/37; #44 stays open for a follow-up design (requester and field checks).

- **v0.2 adoption-ready (P0 issues #38–#46):** plan, decisions and open questions in
  `docs/requirements/v0.2-plan.md`. OSS-09 (#46) done (PR #73); the code of conduct's reporting
  address `surya.conduct@gmail.com` is **provisional** until Ram sets up a project-domain alias.
  OSS-01 (#38) quick start in review (design approved, `docs/design/quickstart.md`; runbook
  `docs/runbooks/quickstart.md`): `make quickstart` with Dex and `surya-demo`, `-development`
  flag and dev-marked material refused without it, `surya dev` commands, `make test-quickstart`
  CI job. Dependabot detection of `compose.quickstart.yaml` still to be confirmed after merge.
- **OSS-03 adapters (#40):** design approved 2026-12-18 (`docs/design/client-adapters.md`, PR
  #81; D1 error + retry on a pause and terminal halt with scope, D2–D4 as recommended).
  `surya-sdk` and `surya-langgraph` for v0.2.0, OpenAI Agents SDK adapter on v0.2.1. PR A (tool
  calling on `surya-gw`, halt scope in both gateways, `surya-demo` tool calls, #87) and PR B
  (client runs, approval dedupe and status, #88) merged.
- **OSS-05 horizontal scale (#42):** design proposed in `docs/design/horizontal-scale.md`
  (HPA + `/readyz`, stream slots in NATS KV, token revocation handle in the lease row, durable
  halt-audit spool in JetStream, soak harness), waiting for approval. Found while designing:
  a revocation on a replica without the token is recorded as confirmed (fixed: handle sealed
  in the lease row, migration 0015, agentgw `kek_env`). Durable halt-audit spool: JetStream
  `SURYA_HALT_AUDIT`, sealed under the KEK, exactly once via `audit.Recorder.RecordOnce`
  (migration 0016); `kek_env` is now required in agentgw config. Console stream limit counted
  across replicas in NATS KV `surya_console_streams` (per user and environment). Helm HPA on
  CPU for both gateways (min 2/3, max 10), `/readyz` once the halt plane has synced, 5 s drain
  before shutdown, reaper jitter. Soak harness in review: `test/soak` (tag `soak`), quick start
  plus `compose.soak.yaml` (three replicas per gateway), `make test-soak`; runs on a throw-away
  EC2 spot instance through `soak.yml` (approved `soak` environment) and `soak-collect.yml`
  (hourly, `soak-watch`). Ram created the AWS stack (`deploy/aws/surya-soak.yaml`, runbook
  `docs/runbooks/soak-runner.md`) on 2026-12-22. The 2-hour dry run passed on 2026-12-23
  (98.2 % of 2,338 runs and 66,364 chat calls, 23 of 23 halts, memory +3.4 %). Its three gaps
  are closed in review (two tenants, leased credentials on every tool call, both gateways
  killed). The 24-hour run waits for agent registration (v0.2, phases 1 to 5).
- **OSS-03 PR 3 (`surya-sdk` 0.1.0):** `sdk/python/surya-sdk`, standard library only (the licence
  gate refuses `httpx`'s `certifi`), `uv` pinned in `tools.lock`, `make test-sdk` (ruff, pytest,
  floor 95 %), `release-sdk.yml` (trusted publishing, tags `sdk-py/vX.Y.Z`); in review.
- **OSS-03 PR 4 (`surya-langgraph` 0.1.0):** `sdk/python/surya-langgraph` (governed chat model,
  governed tools, approvals as LangGraph interrupts, halts leave the graph), licence gate scope
  `pypi-client` (PSF-2.0, `certifi`, `meteorjson`; Ram, 2026-12-26), quick-start user `agent`, agent
  `sdk-hello`, `quickstart.sh token`, `test/sdk` via `make test-sdk-int` in the quick-start CI job;
  in review. Publishing (tags `sdk-py/v0.1.0`, `langgraph-py/v0.1.0`) is Ram's call, by 28 January.
- **OSS-03 PR C (merged):** a kill-switch refusal ends a client run as `TASK_STATE_HALTED` in both
  gateways (any scope; later calls get scope `run`), console "client" badge and halted state; the
  strict-profile rules are covered by agent registration.
- **Open-source adoption requirements** (`docs/requirements/oss-adoption.md`, `ROADMAP.md`):
  approved 2026-12-17; issues #38–#57 in milestones `v0.2 adoption-ready` (P0),
  `v0.3 production-ready` (P1) and `later` (P2). Each needs a design doc before code.
- **After v0.2.0:** its 24-hour soak (started 2026-12-30 on the same gateway code) is still running.
  Open from the v0.2 milestone, for v0.2.1: OSS-02 chart registry and CLI binaries (#39), OSS-06 (#43),
  the OpenAI Agents SDK adapter and publishing to PyPI (#40).

## Next (unscheduled; each needs a design doc and approval first)

- **Scalability gaps** (from the component review on 2026-12-13):
  5. No load or soak test beyond the kill-switch benchmark.
- **PostgreSQL 16 → 18 `pg_upgrade` tooling:** designed in `docs/design/postgres-18-upgrade.md`.
  Build it only when an install with PostgreSQL 16 data needs to move.

## Roadmap issues (waiting on outside standards)

- [#11](https://github.com/NagaRameshKB/surya/issues/11): post-quantum JWT/OIDC and A2A card
  signatures (post-quantum JOSE standard, IdPs, Go libraries).
- [#12](https://github.com/NagaRameshKB/surya/issues/12): post-quantum NATS NKeys and cosign.

## Done

| When | What | PRs |
|---|---|---|
| 2027-01-01 | Three security advisories for v0.1.0 published (GHSA-gxjq-qq3f-wmjj Moderate, GHSA-xrc9-qgr4-6jvx and GHSA-vgjj-g6wx-m7vv Low; fixed in v0.2.0). The v0.2.0 notes and the changelog named only the two Low ones; corrected | (this PR) |
| 2026-12-30 | **v0.2.0 released**: signed multi-arch images, Helm chart, SBOMs, signed air-gap bundle. The licence gate's working files (`license-input-*`) went out as extra assets; fixed in `scripts/image-sbom.sh` for the next release | (this PR) |
| 2026-12-30 | v0.2.0 prepared: notes `docs/releases/v0.2.0.md`, changelog, upgrade steps. The release workflow would have failed at `surya-agentgw`, as an automatic v0.1.1 did unnoticed on 2026-12-22 (its `surya` and `surya-gw` images were pushed without a release and deleted on 2026-12-30): `sbom-licenses.sh` ignored the reviewed licence overrides, and a grpc-gateway test fixture was read as a licence. All images are now checked before any is pushed, `make sec-images` runs the same licence check (`scripts/image-sbom.sh`), and no automatic patch release goes out while a prepared release has no tag. Tests: `test-supply-chain-scans.sh`, `test-release-plan.sh` | #138 |
| 2026-12-29 | Automatic patch releases missed most Dependabot changes: in `scripts/release-plan.sh`, `grep -q` ended the pipe early and `pipefail` reported it as "no update". Test: `scripts/test-release-plan.sh` | (this PR) |
| 2026-12-28 | Security fixes, weekly audits of December, Moderate findings: an approval is spent only in the run it was asked for; a security review covers only the agents that waited for one when it was given, so an agent whose review runs out meanwhile needs its own (migration 0025) | (this PR) |
| 2026-12-28 | Security fixes, weekly audits of December, Low findings: a run's budget cap covers the whole run across months; unconfirmed lease revocations back off, so hopeless ones block neither other retries nor other environments (migration 0026); a planted-instruction case fails any call of the planted tool, and an external agent that can write needs a case that does not expect it; a soak runs only commits on `main` and its report is checked before it sets workflow outputs | (this PR) |
| 2026-12-28 | First 24-hour soak (old commit, spot, uninterrupted) passed every check but memory growth: surya-gw-1 10.6% from one low baseline sample to the post-settle sample, while flat at 18.6–20.7 MB for 23 h. The check now compares the median of the first and last hour after the baseline (3.2% on that run; surya-agentgw-1 4.9%, a slow step-wise rise to watch). Test: `TestGrowth` | (this PR) |
| 2026-12-27 | Soak writes its report so far every hour (`progress.json`: counts, events, memory samples) and the instance uploads it with the log; a spot interruption's report keeps them, and soak-collect shows a running soak's latest progress. The first 24-hour run was reclaimed past 12 hours and left only a stub. Tests: `TestProgress`, `scripts/test-soak-tooling.sh` | (this PR) |
| 2026-12-26 | Soak runner: an on-demand launch failed in every zone ("You cannot specify tags for Spot instances requests if there are no Spot instances requests being created"), because the launch template tagged spot requests. `launch.sh` now tags the spot request only on a spot launch; the template no longer does (stack update needed). Tests: `scripts/test-soak-tooling.sh` | (this PR) |
| 2026-12-24 | Removing a tool server's URL from an environment's `mcp_endpoints` stops calls to its released tools within 10 seconds; before, the list was checked only at release. An operator can also fix a server's URL (`mcp_servers[].url`). Part A of `docs/design/mcp-server-requests.md`. Tests: `TestRemovedServerURLStopsCalls`, `TestServerURLFixedByTheOperator`, `TestUnknownAllowlistRefuses` (unit), `TestRemovedServerURLIsRefused` (DAST) | (this PR) |
| 2026-12-23 | The `token_exchange` secret backend from agentgw `secret_backends` crashed on its first lease: the config names no client secret and `TokenExchange` called a nil `ClientSecret`. It now acts as a public client (`client_id` in the form, RFC 6749 2.3.1). Found while closing the soak's lease gap: no test had issued a lease through a configured backend. Soak now runs two tenants with a lease on every demo-ops call (`surya-demo mcp -sts-clients`, `surya dev seed --tenants 2 --secret-backend`), probes cross-tenant access to halted runs, and restarts surya-gw and surya-agentgw in turn. Tests: `TestTokenExchangePublicClient`, `TestDemoTokenService`, `TestDevSeed`, `test/soak` unit tests, a 12-minute local soak | (this PR) |
| 2026-12-23 | Console fixes found in the quick start: the release page says that release management is not set up instead of three "404:" boxes (`releases` in `/console/config.json`); Dex subjects show their user id, with the full subject on hover (display only); an approved write that ran shows as done in the plan, and one the gateway refused as failed. Tests: `web/test/logic.test.ts`, `TestConfigJSONDevelopmentAndScopes`, browser e2e | (this PR) |
| 2026-12-22 | Starting a run over A2A (`message:send`) while PostgreSQL is down returns 503 `UNAVAILABLE` instead of 403 `PERMISSION_DENIED`, so clients know to retry; found by the soak test (OSS-05). Still fail closed, and a real denial stays 403. Tests: `TestSendPolicyOutageIsUnavailableNotForbidden` (unit), `TestPostgresOutageAgentRunStart` (chaos) | (this PR) |
| 2026-12-22 | Compose Temporal off the deprecated `temporalio/auto-setup` 1.29 (96 fixable HIGH/CRITICAL CVEs, no longer updated) onto `temporalio/server` + `admin-tools` 1.33.0 (0): one-shot `temporal-schema` and `temporal-namespace` jobs, same mutual TLS, verified database TLS and `surya_temporal` role; namespace retention is now the setting `TEMPORAL_RETENTION` (default 7 days, was 24 h). Upgrade steps from 1.29 in `upgrade.md`. Design: `docs/design/temporal-server-images.md` (approved). Tests: `scripts/test-temporal-compose.sh`, quick start | (this PR) |
| 2026-12-21 | Daily scan fixed: `scan-images` folds the newline-separated image lists onto one line, so the third-party images (pgvector, NATS, Temporal, Ollama, Dex) are scanned at last; every scheduled run since 14 Dec had failed on a shell syntax error, not on findings. Release image SBOMs now carry licences (syft reads the module cache, SURYA's own module gets Apache-2.0) and must pass `sbom-licenses.sh` and the licence gate before anything is pushed; v0.1.0's had a licence on 1 of 12/38/55 packages. Tests: `scripts/test-supply-chain-scans.sh` in `make test-tooling` | (this PR) |
| 2026-12-19 | `CONTRIBUTING.md` drift test reads `go 1.27.0` in `go.mod` as Go 1.27: Dependabot's `go get` rewrites the directive, which failed `make verify-all` on the Go bump #90 | (this PR) |
| 2026-12-18 | Daily scan (#36): opa 1.23.3, syft 1.58.0, cosign 3.1.7, regal 0.45.0. Two false findings fixed in `check-updates.sh`: it now reads the Dockerfile build image behind `--platform=` (it was already go1.27.5) and fails closed if it cannot, and it only counts a tag whose pinned asset is published (Regal's "v2.2.3" is a stray 2024 test tag with no release; v0.45.0 is the latest) | #80 |
| 2026-12-17 | OSS-08 part 3 (#45), closes OSS-08: sandbox suite `make test-sandbox` on kind with gVisor (release tarball, SHA-256) and Cilium in its own CI job; fixed the reaper deleting a live sandbox's network policy (policy now carries the deadline); `check-ratchets.sh` no longer aborts on a new suite directory; governor chaos test waits for its second halt plane. `test/components.json` has no gaps left | #77 |
| 2026-12-17 | OSS-08 part 2 (#45): secret lease reaper without bypassing RLS (migration 0014, `surya_reaper`, `surya.due_lease_scopes`, sweep in surya-agentgw every `lease_reaper_interval_seconds`); out-of-process suites for tlspolicy (`TestTLSDowngradeRefused`) and the governor (`TestGovernorLoopHaltsRun`); phone redaction checked at rest | #76 |
| 2026-12-17 | OSS-08 part 1 (#45): Compose model link over TLS 1.3 with hybrid groups and mutual TLS (`surya tls-relay` in Ollama's namespace, per-model `tls` block), both Compose gateways on `post_quantum_tls: required`; unseparated phone numbers redacted. Design: `docs/design/oss-08-correctness-gaps.md`. Part 2 (suites, lease reaper, sandbox) tracked on #45 | #61, #74 |
| 2026-12-17 | OSS-09 contributor on-ramp (#46): `CONTRIBUTING.md`, `GOVERNANCE.md` with the Apache-2.0 licence pledge, `MAINTAINERS.md`, Contributor Covenant 2.1, issue forms, DCO check in CI, drift test for `CONTRIBUTING.md`; good first issues #63–#72 | #60, #73 |
| 2026-12-14 | **v0.1.0 released** (first tag): signed multi-arch images, Helm chart with digests, SBOMs, signed air-gap bundle. Release pipeline fixes from its first runs: PostgreSQL 18 + pgvector before the test gate, skopeo copies by `name@digest`, `verify.sh` finds the pinned cosign | #31–#34 |
| 2026-12-14 | First-install fixes found by a full `docker compose up`: no mount nested under a read-only mount, agentgw gets `SURYA_KEK`/`SURYA_CACHE_KEY`, shipped gateway configs carry `prompt_keys`, Helm `surya-gw` mounts `gateway.yaml` once; rendered-chart and compose tests in `check-deploy`. Release notes in `docs/releases/`, required for a `.0` release | (release branch) |
| 2026-12-14 | Security fixes, pre-release audit 2026-12-14 Low findings: identifiers survive redaction in any case and beside NUL, approvals inbox needs `hitl.read` and `tools/list` needs `tool.call.read`, tool arguments forwarded exactly as validated, provider adapters without redirects, length-prefixed cache role scope, run cancel/signal scoped to the run's tenant and environment, last promotion approval re-checks the gate, `verify.sh` needs a signature check or `--unsigned`, allowed OIDC clients enforced on every token, `required` database TLS must verify the certificate, input estimate counts the system prompt | (private repo) |
| 2026-12-14 | Security fixes, pre-release audit 2026-12-14 Moderate findings: environment kind from the stored environment (token claim must match), `force_hitl` bindings enforced on A2A and eval runs, semantic cache bound to prompt/quarantine/max_tokens, reviewers see exact HITL arguments (oversized gated calls refused; migration 0012), A2A delegator without redirects, small-order Ed25519 keys refused (placeholders fail closed), failed backend revocations retried (migration 0013), untrusted-content envelope fully escaped | (private repo) |
| 2026-12-14 | Security fixes, pre-release audit 2026-12-14 High findings: kill-switch replay on restarted processes, cross-tenant LLM circuit breaker, secret backends bound to tenants/environments (`allow`), Compose NATS/Temporal client authentication (certificate-mapped NATS permissions, Temporal mutual TLS, own DB role) and isolated model servers | (private repo) |
| 2026-12-14 | Architecture, component and request-flow diagrams drawn from the code (`docs/architecture/diagrams/`: PNG, SVG, Mermaid, Python source); README "How it works" section | #30 |
| 2026-12-14 | Regression gates: per-package coverage floors, `test/components.json` maps every dependency, binary and module to chaos/DAST/suite tests, ratchets on eval corpora and suites, surya-gw chaos tests, PR template. Design: `docs/design/regression-gates.md` | #28 |
| 2026-12-14 | Per-agent behaviour baselines feeding the sentinel (add-only, RLS store, migration 0011), `make eval-detection` in CI (42 scenarios: 19/24 attacks caught, 4/18 legitimate runs flagged), routine writes no longer counted as escalation. Design: `docs/design/behaviour-baselines.md` | #27 |
| 2026-12-14 | CLAUDE.md session ritual and this status file | #26 |
| 2026-12-13 | Launch-ready README | #25 |
| 2026-12-13 | PostgreSQL 18 by default: hybrid PQ database link required, checksums on, CI on 18, `make check-pg-pq`. PII redaction no longer mangles UUIDs (it was corrupting run ids in audit records) | #23 |
| 2026-12-13 | PostgreSQL 16 → 18 upgrade design; pgvector 1.0 runbook | #22, #21 |
| 2026-12-13 | Dependabot bumps: Temporal, pgvector 1.0, NATS 2.15, Ollama 0.40, playwright-core | #16–#20 |
| 2026-12-13 | Swappable signatures + hybrid Ed25519/ML-DSA-65 (halt state, release bundles); closes #9, #10 | #15 |
| 2026-12-13 | TLS 1.3 everywhere with hybrid ML-KEM; configurable token algorithms; closes #8 | #14 |
| 2026-12-13 | Fast patching: daily scan, Dependabot everywhere, auto-merge, signed releases | #13 |
| 2026-12-13 | M6: operator console, end-to-end DAST/chaos/red-team, production runbooks | #7 |
| 2026-12-12 | M5: GitHub sync, org-defined environments, commit-SHA promotion and rollback | #6 |
| 2026-12-12 | M4: < 100 ms kill switch, governor, full-flow sentinel | #5 |
| 2026-12-12 | M3: MCP/A2A gateways, signed registries, HITL, orchestrator | #4 |
| 2026-12-12 | M2: LLM gateway, partitioned encrypted cache, cost/trust router | #3 |
| 2026-12-12 | M1: contracts, RLS database, OIDC/ABAC, dynamic secrets, hash-chained audit | #2 |
| 2026-12-12 | M0: architecture, OSS stack, STRIDE threat model, scaffolding | #1 |

## Decisions to remember

- Third-party image CVEs never block CI; SURYA's own images do (2026-12-13).
- No installs exist yet, so PostgreSQL 18 became the default directly; upgrade tooling waits
  for a real need (2026-12-13).
- Post-quantum login tokens wait for standards rather than using a non-standard algorithm
  (2026-12-13).
