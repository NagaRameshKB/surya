# SURYA: Secure Unified Runtime for Your Agents

**A self-hosted governance runtime for AI agents: every tool call is authorised, audited and
stoppable in under 100 ms, on any cloud, on-prem or air-gapped.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/NagaRameshKB/surya/actions/workflows/ci.yml/badge.svg)](https://github.com/NagaRameshKB/surya/actions/workflows/ci.yml)
[![Status](https://img.shields.io/badge/status-pre--production-orange.svg)](#status)

SURYA answers the question every security team asks about AI agents: *what happens when one
goes wrong, and how fast can we stop it?* It sits between your agents and everything they
touch (models, MCP tools, other agents) and enforces identity, policy, human approval,
budgets and an emergency stop, with a tamper-evident record of every decision.

![Run detail: plan graph, a write step blocked for approval, a quarantined tool output and the decision trace](docs/images/run-detail.png)

---

## How it works

![SURYA architecture: who acts, the governed gateways, control plane, supervision, trusted records and what agents touch](docs/architecture/diagrams/architecture.png)

Every request is signed in and checked by policy first, then goes through one of three
governed gateways. The control plane runs and pauses agent work, the supervision plane watches
every run and can stop any of them, and everything is recorded before it happens. See also the
[component diagram](docs/architecture/diagrams/components.png) and
[one irreversible tool call, step by step](docs/architecture/diagrams/request-flow.png)
([all diagrams and their sources](docs/architecture/diagrams/README.md)).

---

## What's inside

### Secure

- **Identity:** OIDC single sign-on (RFC 9207 issuer check), RBAC + ABAC in OPA policies with
  100% policy test coverage.
- **Tenant isolation:** PostgreSQL row-level security (`FORCE RLS`, a non-bypass app role).
  Tenant and environment are part of every cache key, lease, storage prefix and NATS subject.
- **No standing credentials:** task-scoped secret leases of 60–300 s with revocation, and
  token-exchange backends per environment.
- **Tamper-evident audit:** an append-only, SHA-256 hash-chained ledger. The record is written
  *before* the governed action; if the write fails, the action does not happen.
- **Injection defence:** signed system prompts verified on every load, a dual-LLM quarantine
  that turns tool output into bounded data, and untrusted text kept out of the instruction
  channel.
- **Sandboxes:** ephemeral gVisor/Kata pods per task, with egress denied by default.
- **PII redaction** in logs, traces and audit payloads, plus per-tenant keys for crypto-erasure.
- **Post-quantum crypto:**
  - TLS 1.3 on every link with hybrid ML-KEM (X25519MLKEM768), including PostgreSQL 18.
  - Hybrid Ed25519 + ML-DSA-65 signatures for halt state and release bundles.
  - `surya tls check` proves each link.

### Unified

- **One LLM gateway** for OpenAI-compatible endpoints (vLLM, Ollama, llama.cpp, LM Studio,
  OpenAI) and the Anthropic API:
  - per-model circuit breakers;
  - failover before the first streamed token;
  - complexity-, budget- and trust-aware routing.
- **Two-tier cache:** exact and semantic (pgvector). It is HMAC-partitioned by tenant,
  environment, role, commit and policy, and never caches writes.
- **MCP gateway** (spec 2026-07-28) and **A2A v1.0 gateway** with signed agent cards.
- **Signed tool registry:** a tool's risk (`read` / `write` / `destructive` / `requires_hitl`)
  comes from the registry, never from the tool's own description. Drift is detected.

### Runtime

- **Kill switch:** halt one run or everything, propagated in under 100 ms over NATS. The halt
  state is signed, and halts still work when the database is down.
- **Human-in-the-loop:** write and destructive tools pause the durable workflow until a
  reviewer approves the exact call.
- **Durable runs** on Temporal, with chain-of-verification before every external action.
- **Governor:** catches trigger storms, tool loops, run floods, deep or circular delegation, and
  cost spikes. **Sentinel:** scores the whole conversation flow for override, exfiltration and
  escalation.
- **Budgets and cost tracking** per call, per run and per environment.

### Your Agents

- **Environments your organisation defines** (dev, testing, custom, prod), each with its own
  policy profile, budget, secret backend and MCP allowlist.
- **Releases from GitHub:**
  - HMAC webhooks and Actions OIDC ingest, producing signed bundles per commit;
  - an eval and red-team gate before promotion;
  - promotion of the *same digest* (no rebuild);
  - one-click rollback.
- **Domain packs:** data-only bundles of agents, tools, prompts and evals. `core-ops-demo` is the
  reference pack.
- **Operator console:**
  - Mission Control: live runs, metrics and a halt-everything control.
  - Run detail: plan graph, decision trace and deviation alerts.
  - Approval inbox.
  - Governance Studio.
  - Release manager.
- **Observability:** decision traces with structured reasoning, exported as OpenTelemetry GenAI
  over OTLP.

### Cloud-agnostic

- Docker Compose for a single node, a hardened Helm chart (restricted pod security,
  default-deny network policies) for any Kubernetes, and an **air-gap bundle** with a verifier.
- Any model, cloud or local. Permissive open-source dependencies only (Apache-2.0, MIT, BSD,
  ISC, PostgreSQL), enforced by a license gate in CI.

<p>
  <img src="docs/images/mission-control.png" width="49%" alt="Mission Control" />
  <img src="docs/images/approval-inbox.png" width="49%" alt="Approval inbox" />
</p>

---

## How it is verified

Every pull request runs `make verify-all`:

- **Tests:** unit tests at 85%+ coverage and 100% policy coverage, integration tests, and
  row-level-security proofs on a real PostgreSQL 18.
- **Security scans:** SAST, DAST against the running gateways, secret scanning, vulnerability
  and license gates, and SBOMs (CycloneDX + SPDX).
- **Resilience:** chaos tests (NATS, PostgreSQL, Temporal and identity-provider outages must fail
  safe), a prompt-injection red-team corpus, and a kill-switch latency benchmark.
- **Images:** CI also scans SURYA's own images and proves the shipped PostgreSQL negotiates
  post-quantum TLS.

### Compatibility

Every night SURYA runs against real model providers and ten third-party MCP servers: streaming,
tool calls, failover, caching, human approval, tool drift and the audit trail. The full table with
notes is on the [`compat-results`](https://github.com/NagaRameshKB/surya/tree/compat-results)
branch; the [runbook](docs/runbooks/compatibility.md) explains each status.

[![Compatibility matrix with the date of the last run](https://raw.githubusercontent.com/NagaRameshKB/surya/compat-results/compat.svg)](https://github.com/NagaRameshKB/surya/tree/compat-results)

Security patches move fast: a daily scan, Dependabot on every ecosystem, auto-merge for green
patch updates, and signed releases ([patching runbook](docs/runbooks/patching.md)).

---

## Quick start

**Try it in ten minutes** (Docker only; development keys, never for real work):

```sh
make quickstart          # Dex, a mock model, the demo pack; prints users and the console URL
make quickstart-demo     # blocked write, human approval, quarantined tool output, halt
make quickstart-down     # removes everything it generated
```

See [docs/runbooks/quickstart.md](docs/runbooks/quickstart.md).

**Developers** (Go 1.27, PostgreSQL server binaries; no Docker needed):

```sh
make tools        # pinned, SHA-256-verified toolchain into .bin/
make verify-all   # the full gate CI runs
```

**Single node** (Docker Compose): the full steps are in
[docs/runbooks/install.md](docs/runbooks/install.md). In outline:

1. Configure your OIDC provider (two audiences and a public PKCE client for the console).
2. Issue internal TLS certificates: `deploy/compose/make-pki.sh`.
3. Generate secrets and keys: `openssl rand`, and `surya keys generate` for the halt key.
4. Start PostgreSQL, NATS and Temporal, then run `surya db migrate`.
5. Create a tenant: `surya db create-tenant --name acme --env dev=dev --env prod=prod`.
6. Start `surya-gw` and `surya-agentgw`, then open the console at
   `https://<host>:8444/console/`.

**Kubernetes:** `helm install surya deploy/helm/surya -f site-values.yaml` (see the install
runbook). **Air-gapped:** `make airgap-bundle OUT=<dir>`, then
`deploy/airgap/verify.sh <dir>` ([airgap runbook](docs/runbooks/airgap.md)).

---

## Status

SURYA is **pre-production**. All seven milestones (M0–M6) are complete and verified in CI,
and a nightly suite checks it against real model providers and MCP servers
([results](#compatibility)), but it has not yet run at scale. Please try it, break it, and open
issues.

Roadmap items waiting on outside standards:
- [#11](https://github.com/NagaRameshKB/surya/issues/11): post-quantum login tokens and A2A
  card signatures (waiting on the post-quantum JOSE standard).
- [#12](https://github.com/NagaRameshKB/surya/issues/12): post-quantum NATS NKeys and cosign.

---

## Documentation

| | |
|---|---|
| Architecture and threat model | [Diagrams](docs/architecture/diagrams/README.md), [docs/milestones/M0-design.md](docs/milestones/M0-design.md), [docs/architecture/oss-stack.md](docs/architecture/oss-stack.md) |
| Milestone designs and verification reports | [docs/milestones/](docs/milestones/) |
| Post-milestone designs (post-quantum, patching, PostgreSQL 18) | [docs/design/](docs/design/) |
| Production runbooks | [docs/runbooks/](docs/runbooks/README.md) |
| Compliance control map (ISO 27001, SOC 2, GDPR, DPDP) | [docs/compliance/control-map.md](docs/compliance/control-map.md) |
| Contracts (Protobuf, JSON Schema) | [contracts/](contracts/) |
| Roadmap and open-source adoption requirements | [ROADMAP.md](ROADMAP.md), [docs/requirements/oss-adoption.md](docs/requirements/oss-adoption.md) |
| Repository map for contributors and agents | [CLAUDE.md](CLAUDE.md) |
| How it was built: the prompt playbook | [docs/prompts.md](docs/prompts.md) |

SURYA was designed and built with Claude Code, milestone by milestone, behind human approval
gates. [docs/prompts.md](docs/prompts.md) has the prompts and the method.

## Contributing

Start with [CONTRIBUTING.md](CONTRIBUTING.md): prerequisites, clone to a green `make verify-all`,
the gates, and DCO sign-off. How decisions are made and the licence pledge (the open-source
edition stays Apache 2.0) are in [GOVERNANCE.md](GOVERNANCE.md). Everyone follows the
[Code of Conduct](CODE_OF_CONDUCT.md). Issues labelled
[`good first issue`](https://github.com/NagaRameshKB/surya/labels/good%20first%20issue) are a
good place to begin.

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE).
