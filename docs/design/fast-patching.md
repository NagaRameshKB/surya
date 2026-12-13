# Design: fast security patching (post-M6)

Status: APPROVED in scope by Ram on 2026-12-13 (steps 2–5 of the patching plan). It is
delivered as one PR for review. Operations: `docs/runbooks/patching.md`.

## Problem

Every PR was scanned and blocked on high or critical CVEs, but four gaps remained:

- Nothing scanned `main` between PRs.
- Only Go modules and Actions were updated automatically.
- No pipeline produced a patched, signed release.

A CVE published against an unchanged dependency could therefore sit unnoticed.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | **Dependabot, not Renovate**, covers gomod, npm, docker (Dockerfile), docker-compose and Actions | Renovate is AGPL-3.0-only, which invariant 9 denies. Dependabot is a GitHub service, not a dependency |
| 2 | The air-gap image list is **derived from compose** (`deploy/airgap/third-party-images.sh`); `images.txt` is removed | A Dependabot digest bump to compose can no longer drift from the bundle. The test-tooling check moved with it |
| 3 | The Dockerfile pins the build image on the `FROM` line (cross-compiling via `$BUILDPLATFORM`) | Dependabot reads `FROM` lines, not `ARG` defaults. Cross-compiling avoids emulating arm64 |
| 4 | **Daily scan** of `main`: govulncheck and trivy over deps, `trivy image` over first- and third-party images, and `scripts/check-updates.sh` for the Go toolchain and `tools.lock`. It files a single `security-scan` issue | Catches CVEs and outdated pins that no PR touches, without opening a new issue every day |
| 5 | **Auto-merge** only for security advisories that are not major changes, and for patch updates. GitHub auto-merge waits for the required checks | Speed without skipping verification. The workflow never approves and never bypasses checks |
| 6 | Version updates have a **3-day cooldown**; security updates are exempt | A hijacked upstream release is usually pulled within days, so this limits exposure to it |
| 7 | **Release workflow**: tag, manual run, or an automatic patch release after Dependabot changes on `main`. Images are scanned before push, signed keylessly, and get an SBOM attestation. The chart carries their digests; the air-gap bundle is signed keylessly | A merged fix ships without someone having to cut a release. Every artifact can be verified to come from this workflow |
| 8 | `verify.sh` gains keyless verification (`--cosign-identity`, offline `--trusted-root`) | Air-gapped sites can verify release provenance without a long-lived signing key |
| 9 | CI builds and scans SURYA's own images on every PR (`make sec-images`); third-party images are scanned daily (`make sec-images-third-party`) | The Dockerfile is exercised continuously. Third-party images are not a PR gate: on 2026-12-13 the newest NATS, PostgreSQL/pgvector, Temporal and Ollama images all still had fixable HIGH/CRITICAL findings, which no SURYA PR can fix |

## Threats (STRIDE delta)

| Threat | Control |
|---|---|
| T: malicious dependency update merged automatically | Only advisory fixes and patch updates qualify. Full `verify-all` (tests, SAST, license gate, CVE gates) must pass. Cooldown on version updates. Prod still needs the promotion and upgrade path |
| S: release artifacts substituted | Keyless signatures bound to `release.yml` at a tag ref. Digests pinned in the chart. The bundle's SHA256SUMS is signed |
| E: workflow token abuse | Each job requests only the permissions it uses. No `pull_request_target`. Actions pinned by SHA |
| D: scan noise hides a real finding | One open issue with appended findings. Vulnerabilities fail the run, and outdated pins are reported separately |

## Not covered

- Automatic edits to `tools.lock` and the Go toolchain: they are reported daily and changed by hand.
- Deploying to clusters: a site decision, see `docs/runbooks/upgrade.md`.
- Repository settings: an admin must turn on auto-merge and branch protection
  (`docs/runbooks/patching.md`, one-time setup).
