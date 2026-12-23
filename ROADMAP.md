# Roadmap

SURYA's milestones M0–M6 are complete and v0.1.0 is released (pre-production). The next work
makes the open-source edition easy to adopt and ready for production. The requirements, their
priorities and the line between the open-source and commercial editions are in
**[docs/requirements/oss-adoption.md](docs/requirements/oss-adoption.md)**.

| Milestone | Focus | Target |
|---|---|---|
| `v0.2 adoption-ready` (P0) | Ten-minute quick start, public artifacts, LangGraph and OpenAI Agents SDK adapters, real-provider and MCP compatibility matrix, horizontal scale, published benchmarks, fewer sentinel false positives, one registration and security review for every agent, external ones included, contributor on-ramp and licence pledge | 2027-01-31 |
| `v0.3 production-ready` (P1) | Lite profile, more framework adapters, spend firewall, MCP supply-chain shield, OWASP Agentic Top 10 mapping, docs site, upgrade promise | 2027-03-14 |
| `later` (P2) | Identity and security-tool interop, policy replay, crypto inventory, extension points | unscheduled |

Each item is tracked as a GitHub issue labelled `priority:P0|P1|P2` and `edition:oss`. Work
outside the milestone specs gets a design doc in `docs/design/` and maintainer approval before
code. Items waiting on outside standards: [#11](https://github.com/NagaRameshKB/surya/issues/11)
and [#12](https://github.com/NagaRameshKB/surya/issues/12).

The open-source edition is Apache 2.0, and every safety and enforcement control stays in it.
Current progress: [docs/STATUS.md](docs/STATUS.md).
