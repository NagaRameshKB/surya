# Changelog

All notable changes to SURYA. Versions follow [Semantic Versioning](https://semver.org/);
0.x releases are pre-production. Full notes for each release: `docs/releases/<version>.md`.

## [v0.2.0] - 2026-12-30

Notes and upgrade steps: [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md).

### Added
- Ten-minute quick start for development (`make quickstart`).
- Agent registration: signed records, logins, budgets and limits per agent, security review before
  `prod`, an off switch per agent, supervision and evaluation of external agents.
- Client runs and tool calling for agents outside SURYA; Python packages `surya-sdk` and `surya-langgraph`.
- Nightly compatibility suite against real model providers and MCP servers; opt-in MCP 2025-11-25.
- Helm autoscaling, `/readyz`, limits and revocation that hold across replicas, a durable halt-audit spool.

### Changed
- `kek_env` is required in the agent gateway configuration, and NATS needs new permissions.
- `mcp_endpoints` is checked on every call; packs need the new agent fields; the role `agent_runtime` is
  refused from outside; promotions to `prod` need a `security_reviewer`.
- Compose runs Temporal 1.33 and reaches local models over mutual TLS.

### Security
- Three findings that affect v0.1.0: approvals used outside a halted run (Moderate), a run's budget cap across
  months (Low), and retries of lease revocations (Low). Each has a published security advisory.

### Fixed
- Expired secret leases are revoked automatically. More fixes are listed in the release notes.

## [v0.1.0] - 2026-12-14

First tagged release. Notes: [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md).

### Added
- Milestones M0–M6: identity and policy (OIDC, OPA), tenant isolation (PostgreSQL 18 RLS),
  task-scoped secret leases, hash-chained audit, LLM gateway with routing, failover and a
  two-tier cache, MCP and A2A gateways, signed tool and prompt registries, human-in-the-loop
  approvals, durable runs on Temporal, kill switch under 100 ms, governor and sentinel with
  per-agent baselines, signed release bundles and promotion, operator console, OpenTelemetry
  GenAI traces, post-quantum TLS and hybrid signatures.
- Signed release pipeline: multi-arch images on GHCR, keyless cosign signatures, CycloneDX
  SBOM attestations, Helm chart with image digests, signed air-gap bundle.

### Security
- Fixes for every finding of the pre-release security audit (2026-12-14): 4 High, 8 Moderate
  and 11 Low hardening items. Summaries in the release notes.

### Changed
- Secret backends need a tenant/environment allow list; Compose NATS and Temporal require
  client certificates and Temporal has its own database role; placeholder trust keys block
  startup; `verify.sh` needs a signature check or `--unsigned`; `required` database TLS means
  `verify-full`; the approvals inbox needs `hitl.read`; approvers see full arguments and gated
  calls over 8 KiB are refused. See "Upgrade notes" in the release notes.

### Fixed
- A fresh `docker compose up` and the Helm chart start both gateways: no mount nested under a
  read-only mount, the agent gateway gets the LLM gateway's keys, shipped gateway configs
  carry `prompt_keys`, no duplicate mount path in `surya-gw`.

[v0.2.0]: https://github.com/NagaRameshKB/surya/releases/tag/v0.2.0
[v0.1.0]: https://github.com/NagaRameshKB/surya/releases/tag/v0.1.0
