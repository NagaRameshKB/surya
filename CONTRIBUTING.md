# Contributing to SURYA

Thank you for helping. This page takes you from a fresh clone to a green `make verify-all`, the
same gate CI runs on every pull request, and explains what the gates expect from a change.
How decisions are made, and the licence pledge, are in [GOVERNANCE.md](GOVERNANCE.md). Everyone
taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

Security problems: never open a public issue. Report them privately as described in
[SECURITY.md](SECURITY.md).

## 1. Prerequisites

The development platform is **Linux x86_64**; CI runs on Ubuntu 24.04. On macOS or Windows,
use an Ubuntu 24.04 virtual machine or container. The pinned tools in `scripts/tools.lock` are
`linux/amd64` builds.

| Need | Version | Why |
|---|---|---|
| Go | 1.27 (toolchain go1.27.5, from `go.mod`; `go` downloads it if you have any Go >= 1.21) | everything |
| Node.js | 22 | console build and tests (`node:test` with type stripping) |
| PostgreSQL server binaries + pgvector | 18 | throw-away test databases; `scripts/install-pg18.sh` installs both on Ubuntu |
| Docker with the Compose plugin | any current | `make check-deploy` validates `deploy/compose/compose.yaml` |
| Chromium or Google Chrome | any current | browser end-to-end tests; point `CHROMIUM_PATH` at the binary |
| `git`, `make`, `bash`, `curl`, `jq`, `gpg` | distribution packages | scripts and hooks |

No Docker containers are started by the tests: databases, NATS and the identity provider run in
process or as throw-away local servers, so the test suites also work air-gapped.

## 2. Clone to green

```bash
git clone https://github.com/NagaRameshKB/surya.git && cd surya
scripts/install-pg18.sh             # PostgreSQL 18 + pgvector (Ubuntu; uses sudo)
make tools                          # pinned, SHA-256 verified tools into .bin/
make web-deps                       # the console's locked npm dependencies
export CHROMIUM_PATH=/usr/bin/google-chrome   # or your chromium binary
make verify-all                     # everything CI runs; ends with "verify-all: PASS"
```

`make verify-all` takes 20 to 40 minutes on a 4-core machine. `make help` lists every target.
It runs, in order:

| Target | What it checks |
|---|---|
| `lint` | gofumpt, go vet, staticcheck, buf lint and breaking, generated code fresh, OPA and Regal, file and function size limits |
| `check-tests` | regression gates: every component has suite tests, ratchets against the base branch |
| `test-sdk` | Python client packages (`sdk/python`): `uv.lock` current, ruff lint and format, pytest with each package's committed coverage floor |
| `test-sdk-int` | `surya-sdk` and `surya-langgraph` against a running quick start (`test/sdk`; part of `test-quickstart`) |
| `check-web` | `web/dist` matches a fresh build of `web/src` |
| `check-deploy` | Helm lint and render, kubeconform, Compose config, shipped configs load |
| `test-web` | console unit tests, typecheck, browser end-to-end against a real gateway |
| `test-unit` | `go test -race` on a throw-away PostgreSQL, >= 85% coverage and per-package floors |
| `test-int` | end-to-end slice: OIDC, OPA, secret lease, audit (real PostgreSQL) |
| `test-rls` | row-level security proofs as the application role |
| `test-policy` | OPA tests, 100% Rego coverage |
| `test-tooling` | hooks, Action pinning, suite runner, licence gate, DCO check, this file's drift test |
| `sec-sast` | gosec and Trivy misconfiguration |
| `sec-secrets` | gitleaks over the tree and history |
| `sec-vuln` | govulncheck and Trivy, no HIGH or CRITICAL |
| `sec-license` | licence gate over the stack manifest and SBOM (permissive licences only) |
| `sec-dast` | attack harness against both gateways |
| `test-chaos` | NATS, PostgreSQL, Temporal and identity-provider outages fail closed |
| `test-redteam` | red-team corpus through real agent runs |
| `test-compat-self` | the nightly provider and MCP suite checks itself against a stand-in model |
| `eval-detection` | sentinel catch rate and false positives against committed floors |
| `bench-killswitch` | halt propagation p99 < 100 ms across 20 processes |

While you work, run only what you touch, for example `make lint test-unit` or
`go test -race ./internal/audit/...` (DB tests need `scripts/pg-test.sh go test ...`, or set
`SURYA_TEST_PG_DSN`). Run `make verify-all` once before you push.

CI also runs `make sec-images` (build and scan the images) and `make check-pg-pq` (PostgreSQL
post-quantum TLS). Both need Docker and are optional locally.

## 3. What a change needs

- **New behaviour needs a design doc first.** Anything beyond a bug fix or a small, scoped
  improvement starts as a short doc in `docs/design/` (problem, decisions, threats, tests),
  opened as a pull request. A maintainer approves it before code is written. Look at the
  existing docs there for the shape. A `good first issue` already says what to do and needs none.
- **Every change to behaviour ships with a test that fails without it.** `make check-tests`
  refuses a change to product code with no test change. New packages need >= 85% coverage and a
  committed floor (`make coverage-floors`); floors only rise. A new module, binary, Rego policy
  or third-party service needs an entry in `test/components.json`. The details, by kind of
  change, are in [.claude/skills/regression-tests/SKILL.md](.claude/skills/regression-tests/SKILL.md)
  and [docs/design/regression-gates.md](docs/design/regression-gates.md).
- **Never weaken a gate to get green**: no skipped or deleted tests, lowered floors or loosened
  policies. A flaky test needs a root cause, not a retry.
- **The architectural invariants hold.** [CLAUDE.md](CLAUDE.md) lists them with the module
  boundaries and the directory map. It is written for coding agents but is the shortest map of
  the code for anyone.
- **Dependencies must be permissively licensed** (Apache-2.0, MIT, BSD, ISC, PostgreSQL). New
  tools are pinned by version and SHA-256 in `scripts/tools.lock`; GitHub Actions by full
  commit SHA.
- Generated code (`gen/go`, `contracts/openapi`) is never edited by hand: change the proto and
  run `make gen`.

## 4. Sign your commits (DCO)

Every commit in a pull request needs a `Signed-off-by` line matching the commit's author. It
certifies the [Developer Certificate of Origin](https://developercertificate.org/): that you
wrote the change or otherwise have the right to submit it under the project's licence.

```bash
git commit -s -m "telemetry: keep UUIDs beside IBANs"
git commit --amend -s --no-edit          # add it to your last commit
git rebase --signoff origin/main         # add it to every commit on your branch
```

CI runs `scripts/check-dco.sh` on every pull request. There is no contributor licence agreement:
your contribution stays yours, licensed under Apache-2.0.

## 5. Pull requests

1. Fork, branch from `main`, keep one issue per pull request.
2. Fill in the pull request template: what and why, the regression test, how you verified it.
3. Link the issue (`Fixes #123`) and, for new behaviour, the approved design doc.
4. A maintainer reviews it (see `.github/CODEOWNERS`). CI must be green before merge.

On conflicts, merge `main` into your branch; force-pushing over review history makes review
harder.

## 6. Where to start

- Issues labelled [`good first issue`](https://github.com/NagaRameshKB/surya/labels/good%20first%20issue)
  are small, self-contained and say what done looks like.
- `docs/STATUS.md` shows what is in flight and next; `ROADMAP.md` the larger picture.
- Questions: open an issue with the question form, or comment on the issue you are working on.
