# Open-source adoption requirements

Status: **approved** 2026-12-17. Tracked as issues #38–#57. Last updated: 2026-12-17.

SURYA v0.1.0 is secure but hard to adopt. All ten invariants hold and are tested, yet a new
user needs an OIDC provider, a PKI, seven secrets and four services before the first governed
call, and there are no framework adapters, no published real-provider results and no published
scale numbers. This document lists what the **open-source edition** (Apache 2.0) needs so that a
platform engineer can evaluate SURYA in an afternoon and take it to production with confidence.

It also fixes the line between the open-source edition and the commercial editions, so that
contributors and users know what will always be free.

## How this document is used

- Each requirement has an ID (`OSS-NN`), a priority and acceptance criteria. IDs are stable:
  a dropped requirement is marked **withdrawn**, never renumbered.
- **P0** blocks adoption: without it most evaluations stop. **P1** makes SURYA the better choice
  once it is being evaluated. **P2** deepens the lead and can wait.
- Each requirement is one GitHub issue labelled
  `priority:P0|P1|P2` and `edition:oss`, in the milestone for its priority (below).
- A requirement is not a design. Work outside the milestone specs still needs a design doc in
  `docs/design/` and a human approval gate before code (CLAUDE.md, Rule 22), and every change
  ships with its regression tests.
- Source: the SURYA market analysis of 2026-12-14 (competitive landscape, customer pain,
  open-core split) and the gaps recorded in [`docs/STATUS.md`](../STATUS.md).

| Priority | Milestone | Target |
|---|---|---|
| P0 | `v0.2 adoption-ready` | by 2027-01-31 |
| P1 | `v0.3 production-ready` | by 2027-03-14 |
| P2 | `later` | unscheduled |

## Who we are designing for

| Persona | What they need from the open-source edition |
|---|---|
| Developer building an agent | Point their existing framework at SURYA in minutes, without rewriting the agent |
| Platform engineer | Install, scale and upgrade it on their own Kubernetes or a single node, air-gapped if needed |
| Security reviewer | Evidence: how it fails, how fast it stops, what it blocks, what it costs in latency |
| SRE / approver | A console to approve, halt and explain runs |
| Contributor | A clear path to the first merged pull request, and a licence that will not change |

## What the market tells us

- **Governance is now table stakes; enforcement in the request path is not.** Hyperscalers and
  ITSM vendors shipped agent governance in 2026, mostly as identity, posture or observation
  beside the path, and each for its own cloud. SURYA's lead is an out-of-process, fail-closed
  runtime that records before it acts and runs disconnected, on any model and any cloud.
- **Free tiers without audit, SSO or self-hosting push security teams away.** Several popular
  tools keep audit logs, SSO or self-hosting for paid tiers. SURYA's open-source edition already
  includes all of them, and that is a reason to choose it. It must stay that way.
- **The pains that move budgets** are runaway spend, actions nobody can stop or explain, and
  malicious or drifting MCP tools. SURYA already has the controls for each; it lacks the
  on-ramp and the published proof.
- **SURYA's gaps are adoption gaps, not security gaps:** install weight, no framework adapters,
  no real-provider or scale results, a sentinel that flags 4 of 18 legitimate runs, and no
  contributor on-ramp.

## Summary

| ID | Requirement | Priority | Issue |
|---|---|---|---|
| [OSS-01](#oss-01-ten-minute-quick-start) | Ten-minute quick start | P0 | [#38](https://github.com/NagaRameshKB/surya/issues/38) |
| [OSS-02](#oss-02-public-installable-artifacts) | Public, installable artifacts | P0 | [#39](https://github.com/NagaRameshKB/surya/issues/39) |
| [OSS-03](#oss-03-adapters-for-langgraph-and-the-openai-agents-sdk) | Adapters for LangGraph and the OpenAI Agents SDK | P0 | [#40](https://github.com/NagaRameshKB/surya/issues/40) |
| [OSS-04](#oss-04-real-provider-and-mcp-compatibility-suite) | Real-provider and MCP compatibility suite | P0 | [#41](https://github.com/NagaRameshKB/surya/issues/41) |
| [OSS-05](#oss-05-horizontal-scale) | Horizontal scale | P0 | [#42](https://github.com/NagaRameshKB/surya/issues/42) |
| [OSS-06](#oss-06-published-performance-and-resilience-proof) | Published performance and resilience proof | P0 | [#43](https://github.com/NagaRameshKB/surya/issues/43) |
| [OSS-07](#oss-07-sentinel-false-positives-below-1-in-18) | Sentinel false positives below 1 in 18 | P0 | [#44](https://github.com/NagaRameshKB/surya/issues/44) |
| [OSS-08](#oss-08-close-the-known-correctness-gaps) | Close the known correctness gaps | P0 | [#45](https://github.com/NagaRameshKB/surya/issues/45) |
| [OSS-09](#oss-09-contributor-on-ramp-and-licence-pledge) | Contributor on-ramp and licence pledge | P0 | [#46](https://github.com/NagaRameshKB/surya/issues/46) |
| [OSS-10](#oss-10-lite-profile) | Lite profile | P1 | [#47](https://github.com/NagaRameshKB/surya/issues/47) |
| [OSS-11](#oss-11-adapters-for-crewai-google-adk-and-the-claude-agent-sdk) | Adapters for CrewAI, Google ADK and the Claude Agent SDK | P1 | [#48](https://github.com/NagaRameshKB/surya/issues/48) |
| [OSS-12](#oss-12-spend-firewall) | Spend firewall | P1 | [#49](https://github.com/NagaRameshKB/surya/issues/49) |
| [OSS-13](#oss-13-mcp-supply-chain-shield) | MCP supply-chain shield | P1 | [#50](https://github.com/NagaRameshKB/surya/issues/50) |
| [OSS-14](#oss-14-owasp-agentic-top-10-mapping-and-red-team-report) | OWASP Agentic Top 10 mapping and red-team report | P1 | [#51](https://github.com/NagaRameshKB/surya/issues/51) |
| [OSS-15](#oss-15-documentation-site-and-reference-architectures) | Documentation site and reference architectures | P1 | [#52](https://github.com/NagaRameshKB/surya/issues/52) |
| [OSS-16](#oss-16-versioning-and-upgrade-promise) | Versioning and upgrade promise | P1 | [#53](https://github.com/NagaRameshKB/surya/issues/53) |
| [OSS-17](#oss-17-works-alongside-existing-identity-and-security-tools) | Works alongside existing identity and security tools | P2 | [#54](https://github.com/NagaRameshKB/surya/issues/54) |
| [OSS-18](#oss-18-policy-replay-single-cluster) | Policy replay (single cluster) | P2 | [#55](https://github.com/NagaRameshKB/surya/issues/55) |
| [OSS-19](#oss-19-cryptographic-inventory-report) | Cryptographic inventory report | P2 | [#56](https://github.com/NagaRameshKB/surya/issues/56) |
| [OSS-20](#oss-20-stable-extension-points) | Stable extension points | P2 | [#57](https://github.com/NagaRameshKB/surya/issues/57) |

## P0: adoption blockers (`v0.2 adoption-ready`)

### OSS-01 Ten-minute quick start

- **Problem.** The install runbook needs an external OIDC provider, a PKI, seven generated
  secrets and four services before the first governed call. Most evaluators stop there.
- **Requirement.** One command (for example `make quickstart`) brings up a single-node demo
  with Docker Compose: a bundled development identity provider with test users and roles,
  generated development certificates and keys, a mock model provider (no API key needed),
  the `core-ops-demo` pack loaded, and the console open. A real provider key can be added later.
- **Acceptance.**
  - On a clean machine with only Docker, the console shows a run within 10 minutes.
  - A scripted walkthrough shows, in one screen recording of about 2 minutes: a blocked write,
    a human approval, a quarantined tool output and a kill-switch halt.
  - Development keys and certificates are marked as such, and the gateways refuse them unless a
    development flag is set. The production install path is unchanged.
  - The quick start runs in CI on every pull request.
- **Boundary.** Open-source forever.
- **Design.** [docs/design/quickstart.md](../design/quickstart.md) (approved 2026-12-17).
  Runbook: [docs/runbooks/quickstart.md](../runbooks/quickstart.md).

### OSS-02 Public, installable artifacts

- **Problem.** v0.1.0 images are signed but the GHCR packages are not public yet, and the Helm
  chart is installed from the source tree.
- **Requirement.** Public images for `surya`, `surya-gw` and `surya-agentgw`; the Helm chart
  published to an OCI registry; the `surya` CLI as a signed release binary for Linux, macOS and
  Windows; release notes that say how to verify each artifact.
- **Acceptance.** `helm install` from the OCI chart and `docker pull` by digest work without
  credentials; `cosign verify` instructions in the release notes pass.
- **Boundary.** Open-source forever. Long-term-support releases and FIPS builds are commercial.

### OSS-03 Adapters for LangGraph and the OpenAI Agents SDK

- **Problem.** Developers will not rewrite agents to try a runtime. Competing toolkits ship
  adapters for a dozen frameworks; SURYA documents none.
- **Requirement.** Thin, separately versioned adapters for LangGraph and the OpenAI Agents SDK
  that send model calls to `surya-gw` and MCP calls to `surya-agentgw`, carrying the run,
  tenant and environment context, and surfacing HITL pauses and halts as framework-native
  errors or interrupts. A small shared client library (Python first, TypeScript next) holds the
  common code.
- **Acceptance.**
  - The framework's own hello-world agent runs governed after a change of a few lines,
    documented in the adapter README.
  - Integration tests against a running SURYA prove: a write tool pauses for approval, a halt
    stops the agent, and the audit ledger records each call.
  - Adapters take no trust decisions; all enforcement stays in the gateways (invariant 10).
- **Boundary.** Open-source forever.

### OSS-04 Real-provider and MCP compatibility suite

- **Problem.** SURYA has not run against real model providers or third-party MCP servers.
  Security reviewers ask "does it work with what we use?" first.
- **Requirement.** A nightly suite against OpenAI, Anthropic, vLLM and Ollama, and at least ten
  widely used MCP servers, covering streaming, tool calls, failover, caching and HITL.
  Results are published as a compatibility matrix in the README and the docs.
- **Acceptance.** The matrix shows pass/fail per provider, server and feature, with the date of
  the last run; a failure opens an issue automatically. Provider keys live only in CI secrets.
- **Boundary.** Open-source forever. Certified commercial ITSM packs are commercial.

### OSS-05 Horizontal scale

- **Problem.** The component review of 2026-12-13 found five gaps that stop SURYA running on
  more than one replica (STATUS "Scalability gaps").
- **Requirement.** HorizontalPodAutoscaler support in the Helm chart; the console stream limit
  counted across replicas; early token-exchange revocation shared across replicas (sealed handle in the lease row,
  decided 2026-12-18 in [horizontal-scale.md](../design/horizontal-scale.md));
  a durable halt-audit retry spool that survives a pod restart; a 24-hour soak test.
- **Acceptance.** Each gap has a test that fails before the fix; the soak test runs three
  replicas for 24 hours with no leaked leases, no lost audit records and stable memory.
- **Boundary.** Single-cluster scale is open-source forever. Cross-region replication of the
  halt plane and ledger, and DR automation, are commercial.

### OSS-06 Published performance and resilience proof

- **Problem.** An in-path runtime has to show what it costs in latency and what happens when a
  dependency fails. Nobody else in this market publishes these numbers, so publishing them is a
  lead.
- **Requirement.** A reproducible benchmark (`make bench`) and a per-release report: governed
  tool calls per second, p50/p99 added latency per gateway, halt p99 across three replicas, and
  the chaos results (NATS, PostgreSQL, Temporal and IdP outages) from `make test-chaos`.
- **Acceptance.** The report is attached to each release, with the hardware, versions and the
  command to reproduce it; a regression beyond a set threshold fails CI.
- **Boundary.** Open-source forever.

### OSS-07 Sentinel false positives below 1 in 18

- **Problem.** The detection eval flags 4 of 18 legitimate runs. At that rate operators switch
  the sentinel off in production.
- **Requirement.** Cut false positives on the detection corpus to fewer than 1 in 18 without
  lowering the catch rate (19 of 24 attacks today). Grow the legitimate-run corpus so the
  rate is measured on realistic traffic.
- **Acceptance.** `make eval-detection` floors raised to the new rates and enforced in CI; the
  corpus only grows; baselines still never lower a score except for routine writes.
- **Boundary.** Open-source forever. Curated corpus updates as a service are commercial.

### OSS-08 Close the known correctness gaps

- **Problem.** STATUS records gaps a careful evaluator will find: unseparated 10-digit phone
  numbers are not redacted; the secret lease reaper has no caller; local model servers in
  Compose use `http://`, so `post_quantum_tls: required` cannot be set for the whole process;
  the governor, sandbox and tlspolicy have no out-of-process suite.
- **Requirement.** Close each gap with a regression test. The lease reaper needs a design
  decision first (a cross-tenant sweep under RLS).
- **Acceptance.** Each item is removed from STATUS "Next" and the matching entry in
  `test/components.json` names a real suite test.
- **Design.** [oss-08-correctness-gaps.md](../design/oss-08-correctness-gaps.md) (proposed).
- **Boundary.** Open-source forever.

### OSS-09 Contributor on-ramp and licence pledge

- **Problem.** There is no `CONTRIBUTING.md`, code of conduct, governance note or issue
  template, and no public commitment about the licence. After well-known relicensing moves in
  this space, licence trust decides which project platform teams pick.
- **Requirement.** `CONTRIBUTING.md` (build, test, gates, DCO sign-off), `CODE_OF_CONDUCT.md`,
  `GOVERNANCE.md` (how decisions and approvals work, how to become a maintainer), issue and
  feature templates, `good first issue` labels, and a public pledge in `GOVERNANCE.md` that the
  open-source edition stays Apache 2.0 and that no feature released under it moves to a paid
  edition.
- **Acceptance.** A first-time contributor can go from clone to a green `make verify-all` using
  only `CONTRIBUTING.md`; at least ten issues carry `good first issue`.
- **Boundary.** Not applicable.

## P1: production-ready (`v0.3 production-ready`)

### OSS-10 Lite profile

- **Problem.** The full runtime needs PostgreSQL, NATS, Temporal and a sandbox runtime. Many
  teams want the gateways and the ledger first and the rest later.
- **Requirement.** A documented profile with the LLM gateway, MCP gateway, audit ledger, budgets
  and kill switch, without Temporal or sandboxes, that a developer can run in an afternoon and
  upgrade to the full runtime without migrating data.
- **Acceptance.** Every invariant that applies to the lite profile still holds and is tested in
  that profile; features that need Temporal or sandboxes refuse clearly (fail closed) rather
  than degrade silently.
- **Boundary.** Open-source forever.

### OSS-11 Adapters for CrewAI, Google ADK and the Claude Agent SDK

- **Requirement.** As OSS-03, for CrewAI, Google ADK and the Claude Agent SDK, plus the
  TypeScript client library.
- **Acceptance.** As OSS-03.
- **Boundary.** Open-source forever.

### OSS-12 Spend firewall

- **Problem.** Surprise invoices are the most common reason teams add controls. Cloud budget
  alerts can lag spend by up to a day.
- **Requirement.** Predictive cut-off before a budget is breached (based on the projected cost
  of the next call), loop pre-emption for runs that repeat the same steps, provider-wide caps
  per key, and a real-time cost view in the console.
- **Acceptance.** Tests show a run stopped before, not after, it crosses its budget, and a
  looping run halted within a set number of repeats.
- **Boundary.** Enforcement and the live view are open-source. Showback and chargeback reports
  by team or project for finance are commercial.

### OSS-13 MCP supply-chain shield

- **Problem.** Hundreds of thousands of exposed MCP servers, malicious packages and tool
  "rug pulls" (a tool's description changes after approval) are now a top reason security teams
  block MCP.
- **Requirement.** Pin MCP servers by digest; require approval for any change in a tool's
  description or schema; run STDIO servers in the sandbox by default; record provenance
  attestations for servers in the registry.
- **Acceptance.** DAST and red-team cases for a changed tool description, an unpinned server and
  a STDIO server escaping its sandbox, each blocked.
- **Boundary.** Open-source forever.

### OSS-14 OWASP Agentic Top 10 mapping and red-team report

- **Requirement.** Map each OWASP Agentic Top 10 risk to SURYA's controls and the tests that
  prove them; publish the red-team results per release.
- **Acceptance.** A table in the docs with a passing test per mapped control; gaps listed
  openly.
- **Boundary.** The mapping and report are open-source. Auditor-ready evidence packs (ISO 27001,
  SOC 2, GDPR, DPDP) are commercial.

### OSS-15 Documentation site and reference architectures

- **Requirement.** A versioned documentation site built from `docs/` with a getting-started
  path per persona, the compatibility matrix (OSS-04), the benchmark report (OSS-06) and three
  reference architectures: single node, Kubernetes, and air-gapped.
- **Acceptance.** Every page is built from the repository, links are checked in CI, and each
  release publishes its own version.
- **Boundary.** Open-source forever.

### OSS-16 Versioning and upgrade promise

- **Problem.** Platform teams adopt what they can upgrade.
- **Requirement.** A written policy for semantic versioning, deprecation (at least one minor
  release of notice), supported upgrade paths, and the stability of APIs, protos and config
  files; an upgrade test from the previous minor release in CI.
- **Acceptance.** `docs/runbooks/upgrade.md` states the policy; CI upgrades a running install
  from the last release and runs the integration suite.
- **Boundary.** The policy is open-source. Long-term-support branches with backported fixes are
  commercial.

## P2: deepen the lead (`later`)

### OSS-17 Works alongside existing identity and security tools

- **Requirement.** Accept agent identities from the major cloud identity providers as inputs to
  OPA policy, and document exporting traces and audit events over OTLP to existing security and
  observability consoles. SURYA enforces; the buyer's existing console reports.
- **Boundary.** OIDC and OTLP export are open-source. SAML, SCIM and tuned SIEM/SOAR content are
  commercial.

### OSS-18 Policy replay (single cluster)

- **Requirement.** Re-run recorded decision traces against a proposed policy, prompt or model
  before promotion and show what would have been blocked, approved or cost more.
- **Boundary.** Single-cluster replay is open-source. Fleet-wide what-if analysis is commercial.

### OSS-19 Cryptographic inventory report

- **Requirement.** `surya crypto inventory`: every key, certificate and algorithm in use, as a
  machine-readable report, to plan post-quantum migration (issues #11 and #12).
- **Boundary.** The command is open-source. Scheduled exports into compliance evidence are
  commercial.

### OSS-20 Stable extension points

- **Requirement.** Documented, versioned seams (identity sources, notification sinks, evidence
  exporters, console panels) so that commercial modules and community plugins build on SURYA
  without forking it.
- **Acceptance.** No core code path checks a licence key; a test proves the open-source build
  runs every open-source feature with no licence present.
- **Boundary.** The seams are open-source.

## Open-source and commercial boundary

The rule: **every control that makes one cluster safe stays Apache 2.0. What an organization
needs to run many clusters, satisfy auditors and get support at 3 a.m. is commercial.**

**Always open-source (never moved behind a paywall):**

1. Every enforcement and safety control: the ten invariants, kill switch, HITL, governor,
   sentinel, budgets, quarantine, sandboxes, the audit ledger and its verifier.
2. Tenant isolation, OIDC SSO, and OPA RBAC/ABAC with the `default` and `strict` profiles.
3. The LLM, MCP and A2A gateways, routing and caching, and the framework adapters.
4. The operator console for one cluster.
5. Self-hosted and air-gapped installation of one production cluster, including post-quantum
   TLS and signed release bundles.
6. GitHub ingest, eval gates, promotion and rollback for one cluster.

**Commercial editions (not part of the open-source requirements):**

| Area | Commercial scope |
|---|---|
| Identity | SAML 2.0, SCIM provisioning, group-to-role mapping, delegated admin |
| Fleet | Many clusters and organizations, central policy distribution, cross-cluster halt |
| Air-gapped fleet | Offline signed update channel, registry mirror, offline licence |
| HA/DR | Cross-region halt-plane and ledger replication, DR automation |
| Compliance | ISO 27001, SOC 2, GDPR and DPDP evidence packs, auditor portal, external timestamp anchoring |
| Privacy workflows | DSAR intake, crypto-erasure orchestration with certificates, retention policies (the key-destroy mechanism stays open-source) |
| Team collaboration | Shared policy and pack library with review, HITL routing to Slack, Teams, email and on-call |
| Cost reporting | Showback and chargeback by team, project and agent |
| Security operations | Tuned SIEM/SOAR content and certified ITSM packs |
| Distribution | HSM/KMS signing, FIPS 140-3 builds, LTS releases, signed SBOM with VEX, support SLAs |

A commercial module may add to SURYA only through the extension points in OSS-20; it never
changes how an open-source control behaves.
