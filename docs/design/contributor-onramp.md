# Design: contributor on-ramp and licence pledge (OSS-09, #46)

Status: APPROVED by Ram on 2026-12-17 (PR #60); delivered in PR #73. Conduct reporting address: `surya.conduct@gmail.com`, provisional (Ram, 2026-12-17). Issues filed: #63–#72. Requirement:
[OSS-09](../requirements/oss-adoption.md#oss-09-contributor-on-ramp-and-licence-pledge),
issue [#46](https://github.com/NagaRameshKB/surya/issues/46), plan
[v0.2-plan.md](../requirements/v0.2-plan.md) track A. No product code changes.

## Problem

SURYA has a licence (`LICENSE`, Apache-2.0), `SECURITY.md`, a PR template and CODEOWNERS, but no
`CONTRIBUTING.md`, code of conduct, governance note, issue templates or licence pledge. A first-time
contributor cannot learn the prerequisites for `make verify-all` (Go 1.27, Node 22, PostgreSQL 18
server binaries with pgvector, Docker for some suites) or the rules the gates enforce (Rule 22,
regression tests, coverage floors, `test/components.json`) without reading `CLAUDE.md`, which is
written for agents.

## Deliverables (one PR)

| File | Content |
|---|---|
| `CONTRIBUTING.md` | Prerequisites with exact versions, clone to green `make verify-all` step by step (`scripts/install-pg18.sh`, `make tools`, `make web-deps`, the suites that need Docker), running one suite, the gates and what each one refuses, the design-doc rule for new behaviour, PR checklist (points to the template), DCO sign-off with `git commit -s`, where to ask |
| `CODE_OF_CONDUCT.md` | Contributor Covenant 2.1, unchanged text (CC BY 4.0, attributed), with the reporting contact Ram gives (a dedicated alias; see below) |
| `GOVERNANCE.md` | Roles (contributor, maintainer), how decisions are made, the approval gates, how to become a maintainer, and the licence pledge (below) |
| `MAINTAINERS.md` | Current maintainers (Ram) and their GitHub logins; read by the DCO check |
| `.github/ISSUE_TEMPLATE/` | `bug_report.yml` and `feature_request.yml` (GitHub issue forms), `config.yml` with blank issues off and links to private vulnerability reporting and the contributing guide; a third form for questions |
| `.github/workflows/ci.yml` + `scripts/check-dco.sh` | DCO check on pull requests (decision 3) |
| `scripts/test-tooling.sh` | Regression tests for the DCO check and for drift in `CONTRIBUTING.md` (decision 5) |
| `README.md` | A short "Contributing" section linking the three documents |
| GitHub | `good first issue` label exists already; ten new issues carrying it (decision 6) |

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | **Licence pledge in `GOVERNANCE.md`:** the open-source edition stays Apache-2.0; no feature released under it is removed and moved to a paid edition; changing this pledge itself needs a public issue open for 30 days | The requirement's text, made checkable. The 30-day rule stops a silent edit of the pledge |
| 2 | **DCO, no CLA.** Contributions come in under Apache-2.0 and stay there; nobody assigns copyright | Without a CLA the project cannot be relicensed without every contributor's consent, which backs the pledge with something stronger than a promise |
| 3 | **DCO enforced by an in-repo script** (`scripts/check-dco.sh`, run as a CI step on `pull_request`), not the DCO GitHub App. It checks every non-merge commit in `base..head` for a `Signed-off-by` matching the commit author. PRs opened by a maintainer listed in `MAINTAINERS.md`, and by `dependabot[bot]`, are exempt | No new third-party service with write access to the repo; works the same in a fork or mirror. Maintainer PRs are exempt because the maintainer already holds the rights and reviews AI-assisted commits as their own (stated in `GOVERNANCE.md`); requiring a human sign-off on agent-authored commits would be a false attestation |
| 4 | **Governance: single maintainer now, lazy consensus later.** Rule 22 is restated for humans: new behaviour needs a design doc in `docs/design/` and a maintainer's approval before code. A contributor becomes a maintainer after sustained, reviewed contributions and the nomination of an existing maintainer, recorded in `MAINTAINERS.md` by PR | Matches how the project already works; gives a written path to more maintainers |
| 5 | **Drift test:** `test-tooling.sh` checks that `CONTRIBUTING.md` names the Go version from `go.mod`, the Node version from `ci.yml` and every `make` target that `verify-all` depends on | Acceptance says a newcomer needs only `CONTRIBUTING.md`; this keeps it true when the toolchain or gates change. It is the regression test the change ships with |
| 6 | **Ten `good first issue` issues**, chosen from real, small gaps that touch no v0.2 P0 issue's files. Each states the problem, the file, what done looks like and the test it needs. Candidates (I check each against the code again before filing, and file ten): | The acceptance count, without overlapping the tracks |

Candidates for decision 6:

1. `surya version` (and `--version`) prints the build version and commit (`cmd/surya`).
2. `surya --help` / `-h` prints usage to stdout and exits 0; today any unknown form exits 2 on stderr.
3. Console: visible keyboard focus styles (`:focus-visible`) in `web/src/styles.css`, which has none.
4. Console: accessible names on action buttons that name their target, such as "Roll back to
   `<digest>`" (`web/src/views/Releases.tsx`, `Inbox.tsx`).
5. `test-tooling.sh`: the runbook index in `docs/runbooks/README.md` lists every runbook file, and
   no missing one.
6. `test-tooling.sh`: an offline check that relative Markdown links in `README.md` and `docs/` resolve.
7. Lint: every `Makefile` target carries a `##` description so `make help` lists it.
8. More redaction regression cases proving identifiers (UUIDs, SHA-256 digests) survive next to
   each PII rule (`internal/telemetry`, tests only; the phone rule itself stays with #45).
9. `docs/glossary.md`: tenant, environment, lease, HITL, halt, domain pack, quarantine, trust tier.
10. A field-by-field walkthrough of `domain-packs/core-ops-demo` in its `README.md`.
11. `surya tls check --json` for scripted use (`cmd/surya/tlscheck.go`).
12. Clear error text for a malformed `--env name=kind` in `surya db create-tenant`.

## Threats (STRIDE delta)

| Threat | Control |
|---|---|
| T: contribution of code the contributor has no right to give | DCO sign-off checked on every PR commit; maintainer review via CODEOWNERS |
| E: CI step abused from a fork PR | The DCO step runs on `pull_request` (no secrets, read-only token), never `pull_request_target`; it reads commit metadata only and runs no PR code |
| R: pledge quietly weakened | Pledge change needs a 30-day public issue; `GOVERNANCE.md` is CODEOWNERS-owned |

## Answered question

1. **Code of conduct reporting contact (Ram, 2026-12-17):** a dedicated alias (such as a
   `conduct@` address on a project domain or a separate inbox), not a personal address. Until Ram
   gives it, `CODE_OF_CONDUCT.md` carries a visible placeholder and the implementation PR stays
   unmerged; no address is invented.

## Not covered

- The documentation site (OSS-15, #52) and versioning promise (OSS-16, #53).
- Discussions/forum setup: `config.yml` links to Discussions only if you enable them.
- Fixing the good first issues themselves; they are left for contributors.

## Verification

- `make test-tooling` with the new DCO and drift cases (each fails without the change).
- A fresh clone in a clean container, following only `CONTRIBUTING.md`, through `make verify-all`;
  any step missing from the document is added. Result recorded in the PR.
- `make verify-all` green in CI.
