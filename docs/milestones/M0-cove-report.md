# M0 — Tier-A Chain-of-Verification Gate Report

Date: 2026-12-12 · Branch: `m0/architecture-scaffolding` · Command: `make verify-all` → **exit 0**
(`verify-all: PASS`). Toolchain: Go 1.27.5, OPA 1.23.2, Regal 0.43.0, gitleaks 8.30.1,
Trivy 0.77.0, Syft 1.57.2, gosec 2.30.0, staticcheck 0.8.2, govulncheck 1.11.0, all
installed by `make tools` and verified against `scripts/tools.lock`.

## Step 1 — Draft

Delivered: `docs/architecture/oss-stack.md`, `docs/milestones/M0-design.md` (architecture,
boundaries, failure modes, isolation invariants, STRIDE, acceptance tests),
`docs/compliance/control-map.md`, `CLAUDE.md` (+ `AGENTS.md` symlink), `Makefile`, directory
skeleton with module boundary docs, `.github/workflows/ci.yml`, `.github/CODEOWNERS`,
`.claude/` hooks, `scripts/` (pinned tool installer, license audit, limits, suite runner,
guard-rail tests), `policy/rego/.../license.rego` + tests, `supply-chain/` manifest + fixtures.

## Step 2 — Adversarial questions (each tries to falsify an M0 invariant)

| # | Falsification question | Invariant |
|---|---|---|
| Q1 | Can a copyleft/unknown license slip through the gate using SPDX tricks (`AND`, `WITH`, nested parens, lowercase, `+`, missing field)? | A3 |
| Q2 | Does the proposed stack contain a non-permissive component, and does the gate really reject the well-known traps (Redis 8, MinIO, Grafana/Loki/Tempo, Vault, OpenBao, k6, golangci-lint, Llama weights, Mozilla CA bundle)? | A4 |
| Q3 | Can an SBOM component with **no** license metadata pass (fail-open on unknowns)? | A5 |
| Q4 | Can an AI coding agent write a credential or `.env`, or bypass hooks (`--no-verify`, force-push, `core.hooksPath`)? | A7 |
| Q5 | Can a tampered tool binary (Trivy-2026 class, CVE-2026-33634) or a re-pointed Action tag enter CI? Can the CI token write? | A8, A9 |
| Q6 | Can the `PENDING` mechanism mask a real failing suite once it exists? | A11 |
| Q7 | Can `CLAUDE.md` grow past 200 lines, a 300+ line source file land, or `AGENTS.md` drift from `CLAUDE.md`? | A1, A2 |
| Q8 | Are there secrets in the tree/history, or known-exploitable vulnerabilities in what we build with? | A6, A10 |

## Step 3 — Independent proof by tool execution (outputs abridged, not edited)

**Q1 — `make test-policy`**
```
PASS: 16/16
ok   rego coverage 100%
```
Cases include `MIT AND GPL-3.0-only` → deny, `AGPL-3.0-only OR SSPL-1.0` → deny,
`Apache-2.0 WITH LLVM-exception` → deny unless listed as exception, nested parens → deny,
`Apache-2.0+` → deny, `NOASSERTION`/empty/missing field → deny, `GPL-2.0-only OR BSD-2-Clause` →
allow (elects BSD), lowercase operators handled. **Answer: no.**

**Q2 — `make sec-license`**
```
== stack manifest (supply-chain/stack-manifest.json)
ok   75 proposed components, 0 denied
== gate self-test (supply-chain/fixtures/rejected-alternatives.json)
ok   all 19 rejected alternatives denied
```
**Answer: stack is clean; every known trap is rejected by the same policy CI uses.**

**Q3 — `make test-tooling` (SBOM cases) + `make sec-license`**
```
ok   license gate: unlicensed library denied
ok   license gate: AGPL library denied
ok   license gate: MIT AND GPL expression denied
ok   license gate: curated override applies
== repository SBOM (build/sbom/repo.cdx.json)
ok   3 third-party components in SBOM, 0 denied
```
**Answer: no — unknown is denied.** The 3 SBOM components are pinned GitHub Actions (MIT) resolved
via `supply-chain/license-overrides.json` (CODEOWNERS-reviewed, each with a source URL).

**Q4 — `make test-tooling` (hook cases)**
```
ok   pre-tool hook: blocks writing .env (exit 2)
ok   pre-tool hook: blocks AWS access key in Go file (exit 2)
ok   pre-tool hook: blocks private key in Edit (exit 2)
ok   pre-tool hook: blocks GitHub token (exit 2)
ok   pre-tool hook: blocks Anthropic API key (exit 2)
ok   pre-tool hook: blocks DSN with inline password (exit 2)
ok   pre-tool hook: blocks git commit --no-verify (exit 2)
ok   pre-tool hook: blocks git push --force (exit 2)
ok   pre-tool hook: blocks core.hooksPath change (exit 2)
ok   pre-tool hook: allows benign Go source (exit 0)
ok   PreToolUse wired / ok PostToolUse wired
```
**Answer: blocked.** Residual risk: regex + gitleaks can miss encoded/novel secrets; CI
`make sec-secrets` (full history) is the second layer.

**Q5 — `make test-tooling` (supply chain)**
```
ok   every action pinned to a full commit SHA
ok   .github/workflows/ci.yml: top-level token is read-only
ok   .github/workflows/ci.yml: no pull_request_target
ok   every binary tool has a SHA-256 pin
ok   checksum mismatch aborts install
```
**Answer: no.** A substituted binary aborts with `CHECKSUM MISMATCH` and nothing is installed.

**Q6 — `make test-tooling` (suite runner)**
```
ok   empty suite reports PENDING
ok   existing suite propagates failure
```
**Answer: no.** As soon as `test/integration`, `test/rls` or `test/dast` contain tests, the real
command runs and its exit code is returned.

**Q7 — `make check-limits` + negative tests**
```
ok   CLAUDE.md 98 lines
ok   AGENTS.md -> CLAUDE.md
ok   scanned 34 source files for the 300-line limit
ok   210-line CLAUDE.md rejected
ok   300+ line source file rejected
ok   AGENTS.md copy (not symlink) rejected
```
**Answer: no.**

**Q8 — `make sec-secrets sec-vuln sec-sast lint`**
```
gitleaks dir … no leaks found      gitleaks git … no leaks found
govulncheck … No vulnerabilities found.
trivy fs --scanners vuln --severity HIGH,CRITICAL → go.mod: 0
gosec -quiet ./... → (no findings)      lint: ok (vet, staticcheck, opa check --strict, regal)
```
**Answer: clean** — after the fixes below.

## Step 4 — Reconcile: discrepancies found and fixed during this cycle

| Found by | Discrepancy | Fix |
|---|---|---|
| govulncheck | The draft pinned Go 1.24 (out of support); the 1.24.7 standard library carried 65 known vulnerabilities | `go 1.27` / `toolchain go1.27.5`; re-scan clean |
| staticcheck | Analysers were built with Go 1.26 and could not load Go 1.27 packages | installer pins `GOTOOLCHAIN` and stamps tool versions with the Go version |
| Regal | 11 lint violations in the license policy (layout, comprehensions, entrypoints) | fixed; `regal lint` clean |
| SBOM gate | Normaliser crashed on components without a purl; GitHub Actions carry no license metadata and would be denied | skip `file` components; curated `license-overrides.json` |
| Network | `vuln.go.dev` was unreachable from the build sandbox | `GOVULNDB` override (Google's GCS mirror here; a `file://` mirror for air-gap). CI uses the default |

## Honest limits of this gate

- `test-int`, `test-rls`, `sec-dast` and the 85 % coverage gate print `PENDING(M1)`: there is no
  application code yet, by design (Rule 22). They activate automatically in M1.
- `trivy --scanners misconfig` found nothing to scan yet (no Dockerfiles/manifests); it becomes
  meaningful in M1 when `deploy/` gains content.
- Hooks were proven by feeding them Claude Code's hook JSON; a live Claude Code session in this
  repo was not used as the test harness.
- The first CI run on GitHub has not happened yet; it runs on the PR.

## Decisions requested (from `oss-stack.md` §4)

D1 license scope · D2 in-house Secret Broker, OpenBao only as an optional external adapter ·
D3 license gate applies to model weights · D4 Temporal as the workflow engine.

**Gate status: APPROVED by Ram on 2026-12-12 with D1–D4 as recommended. Milestone 1 may start.**
