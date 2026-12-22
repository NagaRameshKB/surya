# Security patching

Goal: a fix for an important vulnerability in any component reaches every environment fast,
through the same verified path as any other change. No step is skipped to go faster.

## Deadlines

| Severity (CVSS / vendor) | Patched release published | Deployed to prod |
|---|---|---|
| Critical, or actively exploited | 48 hours | 72 hours |
| High | 7 days | 10 days |
| Medium | 30 days | next scheduled upgrade |
| Low | next routine update | next scheduled upgrade |

## How a fix arrives

| Component | Watched by | Fix arrives as |
|---|---|---|
| Go modules (`go.mod`) | Dependabot security + weekly updates; daily govulncheck | Dependabot PR |
| Console npm packages (`web/package-lock.json`) | Dependabot; daily trivy | Dependabot PR |
| Go build image (`Dockerfile`) | Dependabot `docker` | Dependabot PR |
| MCP servers of the compatibility suite (`test/compat/servers`) | Dependabot; daily trivy (`make sec-vuln-compat`) | Dependabot PR. Not a PR gate: they never ship |
| PostgreSQL, NATS, Temporal, Ollama (`deploy/compose`) | Dependabot `docker-compose`; daily trivy image scan (`make sec-images-third-party`) | Dependabot PR (the air-gap list derives from compose). Not a PR gate: upstream images often carry fixable CVEs even in their newest release, which would block every PR on something no PR can fix |
| GitHub Actions | Dependabot | Dependabot PR |
| Go toolchain / standard library | daily govulncheck (stdlib CVEs); `scripts/check-updates.sh` | `security-scan` issue: bump `toolchain` in `go.mod` and the `FROM golang:` line together |
| Pinned tools (`scripts/tools.lock`) | `scripts/check-updates.sh` | `security-scan` issue: new version + SHA-256 from the upstream checksums file |
| First-party images (`surya*`) | trivy on every PR (`make sec-images`) and in the release | rebuilt by the release workflow |

The daily scan (`.github/workflows/security-scan.yml`, 05:17 UTC) opens one issue labelled
`security-scan`, or comments on the open one, with the findings.

## The fast lane

1. **Dependabot PR.** CI runs `make verify-all` and `make sec-images` on it.
2. **Auto-merge** (`.github/workflows/dependabot-automerge.yml`) turns on GitHub auto-merge for:
   - any PR that fixes a security advisory, unless it is a major version change;
   - any patch-level update.

   The PR then merges by itself when every required check is green. A red check keeps it
   open, and nothing is approved or bypassed. Minor and major version updates wait for a review.
3. **Automatic patch release** (`.github/workflows/release.yml`). When a Dependabot change lands
   on `main`, the next patch version (vX.Y.Z+1) is built:
   - images on GHCR by digest, refused on any fixable HIGH/CRITICAL CVE;
   - images signed keylessly, with their SBOMs attested;
   - the Helm chart, with those digests set;
   - the air-gap bundle, signed keylessly.

   Everything is published as a GitHub release.
4. **Deploy** with [upgrade.md](upgrade.md): dev, then testing, then prod, with the same
   digests (invariant 8). Before deploying, check the signature:

   ```sh
   cosign verify ghcr.io/<owner>/surya-agentgw@sha256:... \
     --certificate-identity-regexp '^https://github.com/<owner>/surya/.github/workflows/release.yml@refs/' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```

5. **Air-gapped sites** download the release parts and reassemble them with
   `cat surya-airgap-vX.Y.Z.tar.part-* | tar -x`. Verify with
   `deploy/airgap/verify.sh <dir> --cosign-identity '<as above>'`. Offline, also pass
   `--trusted-root trusted_root.json`, copied from a connected machine's `~/.sigstore/root/`
   after one online verify. Then continue with [airgap.md](airgap.md) step 3.

## Toolchain and tool fixes (not automatic)

Dependabot cannot edit `scripts/tools.lock` or the Go toolchain line. For those:

1. Open a branch.
2. Update the version, and the SHA-256 from the upstream checksums file (never one computed
   from your own download).
3. Run `make tools verify-all`, then open a PR.
4. After merge, cut the release with **Actions → release → Run workflow** (version `vX.Y.Z`).

## When no fix exists yet

- Actively exploited, and a SURYA component is exposed: **global halt**
  ([killswitch-drill.md](killswitch-drill.md)), or remove the affected MCP server or model
  from the environment's allowlist.
- Record the mitigation in the `security-scan` issue, and keep it open until the fixed version ships.
- Track vendor fixes. Dependabot opens the PR as soon as a fixed version exists.

## One-time setup (repository settings, by an admin)

- Settings → Code security: **Dependabot alerts** and **Dependabot security updates** on.
- Settings → General: **Allow auto-merge** on.
- Branch protection (or a ruleset) on `main`: require the `make verify-all` check. Without
  it, auto-merge would not wait for CI.
- Optional: a Dependabot secret `DEPENDABOT_ALERTS_TOKEN` (fine-grained, "Dependabot alerts:
  read"), so minor-level security fixes merge automatically too.
- Actions → General: workflow permissions read-only (the workflows ask for what they need).
