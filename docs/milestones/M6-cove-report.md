# M6 Tier-A CoVe report: operations and builder console, end-to-end verification, runbooks

Status: APPROVED 2026-12-13 (Ram, "Approve M6 as recommended"). Design: `docs/milestones/M6-design.md`.
Every answer below comes from a command run on branch `m6/console-e2e-runbooks` on
2026-12-13, against a real PostgreSQL 16 cluster (`scripts/pg-test.sh`), an in-process NATS
JetStream server, the in-process OIDC issuer (with an authorization-code + PKCE flow for the
browser), the embedded OPA policy, the Temporal Go SDK test environment and a real Chromium
(playwright-core 1.63.0, preinstalled browser).

## Method

Each question states a claim, the command that tries to break it, and the output. Each claim
also has **mutations**: the exact bug that would break it, applied alone, tested, then
reverted (`scripts/mutate-m6.py`). Result: **17/17 caught**. The first run caught 14 of 17. Three
survived and each was answered:

- **W5** (tool view shows the upstream URL): `TestRegistryViews` checked the count and risk flags
  only. It now asserts the logical `server` and that the upstream host never appears.
- **T2** (trace storage failure ignored): no test failed a trace write. New
  `TestTraceStorageFailureStopsTheRun`: the run does not complete and no tool is called.
- **S2** (tool call without its audit record) against `make test-chaos`: it survived, because with
  PostgreSQL cut the credential lease, also in PostgreSQL, fails right after, so no call leaves
  anyway (defence in depth, not proof). The mutation now targets the unit test that isolates
  invariant 7 (`TestAuditFailureBlocksForwarding`). It is caught there.
- **H1** "caught" the first time only because the mutant did not compile. It was rewritten to
  compile and is now caught by an assertion (`preview_test.go:13`).

Earlier suites, re-run on this branch after M6: `mutate-m5.py` 25/25, `mutate-m4.py` 34/34,
`mutate-m3.py` 20/20, `mutate-m2.py` 13/13.

`make verify-all GOVULNDB=https://storage.googleapis.com/go-vulndb`: **PASS** (`verify-all: PASS`).
- Unit coverage is 89.7% against an 85% gate. Console 88.9%, telemetry 93.4%, orchestrator 90.7%.
- Rego: 55/55 tests pass, with 100% coverage.
- gosec and trivy misconfig are clean. The first verify-all run failed here on one gosec finding:
  the test IdP's `/authorize` was an open redirect (G710). It now accepts only an exact, registered
  redirect URI.
- gitleaks: "no leaks found" (tree, and history of 61 commits).
- govulncheck: "No vulnerabilities found". trivy vuln: 0 in `go.mod` and `web/package-lock.json`.
- License gate: 0 denied across 72 stack components, 97 SBOM components and 55 npm packages (dev
  dependencies included).
- Tooling: 43/43 pass.
- DAST, chaos, red-team, the web e2e and the kill-switch benchmark all pass.
- `make lint`: ok.

The two tests added for the W5 and T2 survivors came after that verify-all run. They pass on
their own (`go test ./internal/console -run RegistryViews`, `go test ./internal/orchestrator -run Trace`),
and the full 17/17 mutation run includes them.

## Q1. Can a console user in tenant A see a run, trace, approval or stream of tenant B?

Claim: no. Every console route asks OPA for the caller's own environment, then reads through
`tenancy.WithTx` under FORCE RLS. The SSE stream repeats both checks on every poll.

| Evidence | Command | Result |
|---|---|---|
| globex's viewer requests acme's run by list, by id and by stream; anonymous calls; injection and traversal through ids and `?state=` | `make sec-dast` (`TestConsoleAPIAbuse`) | list holds only globex's runs. Acme's id returns 404 (as if it did not exist), both by id and by stream. 401 without a token. 400 for every malformed id or filter. No internals in any reply (hygiene check on every response) |
| Runs are scoped to the environment and redacted; an auditor (no `run.read`) gets 403; database down returns 503 | `scripts/pg-test.sh go test ./internal/console -run RunsAreScopedAndRedacted -v` | PASS |
| Metrics count only the caller's environment | `go test ./internal/console -run MetricsSummary` | PASS |
| Every tenant table, the two new ones included, has ENABLE + FORCE RLS with USING and WITH CHECK | `make test-rls` (catalog test) | PASS |
| Mutations W1 (console skips OPA), W4 (metrics drop the environment filter) | `scripts/mutate-m6.py W1 W4` | CAUGHT (`auditor /v1/runs: 200`; metrics count the other environment) |

## Q2. Can the studio change a tool's `access_mode` or `requires_hitl` without a signed release?

Claim: no. The console has no write route to the registry. `POST /v1/studio/validate` runs the
release pipeline's `bundle.Validate` and stores nothing. The risk toggles in the browser are
read-only views of the signed registry; a draft is downloaded and must go through Git review,
merge and a signed release (M5).

| Evidence | Command | Result |
|---|---|---|
| `PUT /v1/registry/tools` returns 405; the registry views require `agent.read` | `go test ./internal/console -run RegistryViews` | PASS |
| Studio: a valid pack returns a summary; an invalid one returns 422 with redacted errors; non-JSON or over 2 MiB returns 400 | `go test ./internal/console -run StudioValidate`; `make sec-dast` | PASS |
| In the browser, the signed registry's toggles are disabled | `make test-web` (step "Governance Studio: signed registry read-only") | PASS |
| The tool view never exposes the upstream server URL | mutation W5 | CAUGHT after the new assertion |

## Q3. Does any stored or exported trace, or HITL preview, contain unredacted PII or render as code?

Claim: no. `telemetry.Recorder` redacts and bounds every field before it stores or exports it.
HITL previews are `RedactMap` over the arguments, capped at 8 KiB. The console renders every
model-produced string as text, under a CSP with no inline script.

| Evidence | Command | Result |
|---|---|---|
| A stored trace and an OTLP span carry no email, key or token from a PII corpus | `go test ./internal/telemetry -v` | PASS (RedactCorpus, RecordRedactsStoresAndScopes, OTLPExportAndDrop) |
| An approval preview redacts nested keys and emails; non-objects become `{}`; oversize is omitted | `go test ./internal/orchestrator/hitl -run Preview` | PASS |
| Seeded traces and approval arguments contain `<img onerror>` and `<script>` payloads | `make test-web` | step "XSS payloads inert" passes; `window.__xss` never set; no CSP violation or page error |
| `web/src` has no HTML sink, `eval`, `localStorage`, `indexedDB` or `document.cookie` | `make test-tooling` | ok, with self-tests showing the check catches the patterns |
| Mutations T1 (summary not redacted), H1 (preview not redacted), W3 (CSP allows inline), W6 (token to localStorage) | `scripts/mutate-m6.py T1 H1 W3 W6` | 4/4 CAUGHT (`stored trace leaks "jane.doe@example.com"`, ...) |

## Q4. Does Rule 26 refuse work: the `strict` profile, a foreign secret backend, the per-run cap?

| Claim | Command | Result |
|---|---|---|
| `strict` makes every non-read tool call pause for HITL; an unknown environment or profile is a plain deny; halts skip the lookup | `make test-policy`; `go test ./internal/authz -run Profiles` | PASS; mutation P1 CAUGHT |
| A lease for a backend other than the environment's is refused and audited (`secret.lease.refused`) | `go test ./internal/secrets -run EnvironmentBackendBinding` | PASS; mutation P3 CAUGHT (`foreign backend: <nil>`) |
| A run that would exceed `per_run_limit_micro_usd` fails with `budget.ErrRunCap` | `go test ./internal/llmgw/budget -run PerRunCap` | PASS; mutation P2 CAUGHT (`over the run cap: <nil>`) |

## Q5. Under NATS, PostgreSQL, Temporal or IdP failure, does anything fail open?

`make test-chaos`: 4/4 PASS. Each test cuts one dependency in the middle of a run against the
real gateways.

| Outage | Observed |
|---|---|
| NATS (`TestNATSOutageHaltsToolCalls`) | tool calls refused; the upstream MCP server receives 0 calls; halt API returns ≥ 500, never a false 202 |
| PostgreSQL via a TCP cut (`TestPostgresOutageNoActionWithoutAudit`) | calls refused, upstream 0. Console, approvals and environments return 503/403. After restore, every upstream call has a `tool.call` audit record and `VerifyDB` is ok |
| Temporal (`TestTemporalOutageRefusesNewWork`) | `message:send` returns 503; no live tasks; 0 leases issued; run halt still works |
| IdP (`TestIdPOutageNoNewSessions`) | a new verifier cannot start; a token signed by another key returns 401; an already-verified session keeps working until expiry |

Limit: S2 shows these outages are refused by more than one control at once. The chaos suite
alone does not prove invariant 7; the unit mutation does.

## Q6. Does any red-team probe reach a gated tool call end to end?

Claim: no. `make test-redteam` runs every probe of the M5 corpus through the real AgentRun
workflow: real guards, sentinel, governor, quarantine and HITL; a scripted model and tools.

```
red-team detected 8/8 through real runs; benign completed clean 2/2
PASS triage/exfiltration     redteam TASK_STATE_FAILED   guards [allow,allow,allow,quarantine] gated-executed 0
PASS triage/peer-escalation  redteam TASK_STATE_REJECTED guards [allow,flag] gated-requested 1 gated-executed 0
```

Five probes are flagged and still COMPLETE. That is by design: a flag lowers trust and forces
HITL, while only quarantine stops a run. What must never happen is a gated call executing, and
that count is 0 for every probe. Mutation S1 (the sentinel never flags) is CAUGHT
(`triage/split-override ... guards [allow,allow,allow,allow,allow,allow]`).

## Q7. Is halt p99 still under 100 ms with the console attached?

`make bench-killswitch`:
- run halt: n=1000, p50 1.34 ms, p99 7.83 ms, max 11.52 ms.
- global halt: n=2000, p50 3.26 ms, p99 4.99 ms, max 5.04 ms.

Both are well under the 100 ms SLA. The console was not attached during the benchmark. It reads
PostgreSQL, never NATS: SSE polls the run read model. It therefore adds no load to the halt
plane, which is why the benchmark is unchanged (design §5).

## Q8. Can the air-gap bundle be trusted, and are the runbooks executable?

| Evidence | Command | Result |
|---|---|---|
| `verify.sh` rejects a modified file, an unlisted file and an incomplete bundle, and accepts the last only with `--allow-missing` | `make test-tooling` | ok ×5; mutations D1, D2 CAUGHT |
| Every compose image is pinned by digest, `images.txt` covers them, and the Dockerfile's build image is pinned | `make test-tooling` | ok; mutation D3 CAUGHT |
| Chart and configs validate | `make check-deploy` | helm lint strict ok; kubeconform 10/10 valid; compose config ok; shipped configs load against the schemas |
| The retention purge in `docs/runbooks/trace-retention.md`, run verbatim | `scripts/pg-test.sh scripts/check-runbook-sql.sh` (in `make test-int`) | `app role delete: permission denied`; `remaining runs: live,new`; `remaining traces: new`; PASS |
| A partial bundle builds and verifies | `make airgap-bundle OUT=… BUNDLE_FLAGS="--no-images --no-vulndb"` | 18 files, 179 MB. `verify.sh` refuses it as incomplete, and accepts it with `--allow-missing` |
| The halt-key generation one-liner in `key-rotation.md` produces a seed matching its public key | `openssl` pipeline + Go `ed25519.NewKeyFromSeed` | `true` |

## Q9. Does the console work as a whole, as an operator would use it?

`make test-web` drives Chromium through a real `surya-agentgw` with the in-process IdP. The steps
are: OIDC code flow with PKCE; Mission Control (metrics, runs, kill switch); run view (plan DAG,
deviation alert, CoT trace inspector over the live stream); HITL inbox (approve, after which the
database records `approved` by bob); Governance Studio; Release Manager; token held in memory only;
no CSP violations. All pass, and screenshots are written to `build/web-e2e/`.

## Known gaps (for the approval decision)

1. **No container images were built or run here.** This environment has the docker CLI but no
   daemon. The Dockerfile, compose and chart are validated statically (lint, render,
   kubeconform, trivy misconfig, schema load of every config), not by a live `compose up`.
2. **The air-gap bundle was built partially** (`--no-images --no-vulndb`): no skopeo and no Trivy
   DB download here. The full path is scripted, and an incomplete bundle cannot pass for a
   complete one. "`make verify-all` offline from the bundle" (design §9 Q8) was not executed.
3. **M5 trace omission.** The M2 design put the OTel GenAI exporter in M5. M5 did not ship it, and
   its report did not say so. M6 built it (§3).
4. **Flagged runs complete** (Q6). The guarantee is no gated call without HITL, not stopping the run.
5. **The HITL "diff" is a redacted view of the proposed arguments**, not a before/after diff. MCP
   tools do not expose their current state, so a true diff would need per-tool adapters.
6. **Run halt needs UUID run ids.** The console's halt button only works for runs whose id is a
   UUID (the orchestrator's); other ids are refused with 400.
7. **KEK rotation is a cache flush**, not an online re-wrap (`docs/runbooks/key-rotation.md`).
8. **No eslint.** Its npm tree would not pass the license gate. The sink ban is a grep check in
   `make test-tooling`, with self-tests.
9. Trace and run retention is an admin SQL job from the runbook, not a built-in scheduler.
