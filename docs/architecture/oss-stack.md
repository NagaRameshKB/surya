# SURYA — Permissive OSS Stack Proposal (Milestone 0)

Status: **APPROVED at the M0 gate on 2026-12-12 (D1–D4 as recommended).**
Machine-readable twin: [`supply-chain/stack-manifest.json`](../../supply-chain/stack-manifest.json).
Every row below is evaluated by the license gate (`make sec-license`); the proposal itself is
tested, not asserted.

## 1. License gate (Rule 4)

**Allowlist (SPDX):** `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `PostgreSQL`.
Additions that are *more* permissive than the list (Decision D1): `0BSD`, `Unlicense`/`CC0-1.0`
(public-domain dedications, e.g. Go's embedded tzdata), and `MIT-0` (MIT without the attribution
clause; added in M1 for `segmentio/asm`, an OPA transitive dependency — approved at the M1 gate).
Files an SBOM tool cannot classify appear as `sha256:<hash>`; they are denied unless the exact
hash is listed as a reviewed NOTICE / non-license file in `policy/data/surya/license/data.json`.

**Forbidden:** AGPL, GPL, LGPL, SSPL, BUSL/BSL, RSAL, Elastic, Commons Clause, any proprietary
or "source-available" license. **Unknown / `NOASSERTION` / unparseable = deny.**

SPDX expressions: `A OR B` passes if any alternative passes (we elect the permissive one);
`A AND B` passes only if every term passes; `WITH` exceptions and parentheses are denied unless
an exact expression is listed in `policy/data/license-exceptions.json` (empty at M0).

**Scope (Decision D1 — please confirm):**

| Scope | Gate | Rationale |
|---|---|---|
| Go module graph of every SURYA binary | strict, deny-by-default | linked code we distribute |
| npm *production* graph of the web console | strict | shipped to browsers |
| First-party container images | strict; built `FROM scratch` | no OS packages at all |
| Bundled third-party services (Postgres, NATS, …) | the component's own license must pass | run as separate programs |
| OS packages *inside* third-party upstream images | inventoried in SBOM, reported, not failed | mere aggregation; glibc (LGPL) etc. |
| Dev/CI tooling we choose | must pass | chosen accordingly (no golangci-lint, shellcheck, hadolint, Semgrep CE, k6) |
| Host OS (Linux kernel, GNU make, bash, git, systemd) | out of scope | platform, not a dependency |
| LLM model **weights** | must pass (Apache-2.0/MIT weights only by default) | Llama/Gemma custom licenses are not OSI |

## 2. Proposed stack

| Concern | Choice | License | Why this one | Rejected (license / reason) |
|---|---|---|---|---|
| Backend language | **Go 1.24+** | BSD-3-Clause | static binaries (air-gap, `FROM scratch`), first-class Temporal/NATS/OPA/OTel SDKs, small CVE surface | Python runtime (packaging + transitive-license sprawl) |
| Frontend | **TypeScript + React**, bundled by **esbuild** | MIT | mainstream; the committed build is embedded, so air-gapped builds need no Node | Vite 8 (pulls lightningcss, MPL-2.0: denied by the gate, M6) |
| DAG / flow view | own SVG layout (`web/src/dag.ts`) | — | plans are linear chains; no dependency needed (M6) | @xyflow/react (MIT) not needed |
| Contracts | **Protobuf + buf + ConnectRPC**, JSON Schema 2020-12, OpenAPI 3.1 generated | Apache-2.0 | one IDL → gRPC, gRPC-Web, JSON/HTTP | — |
| Durable workflows | **Temporal** (server + Go SDK) | MIT | durable timers/signals = HITL pause/resume, cancellation = kill switch, idempotent activities, Postgres persistence | Restate (BUSL-1.1), Cadence (heavier ops); DBOS (MIT) kept as lightweight fallback |
| Relational DB | **PostgreSQL 16+** | PostgreSQL | `FORCE ROW LEVEL SECURITY`, logical audit, one engine for OLTP + vectors | — |
| Vector search | **pgvector** | PostgreSQL | vectors live under the **same RLS policies** as tenant data: semantic-cache isolation is enforced by the database, not app code | Qdrant (Apache-2.0) as opt-in scale-out adapter |
| Cache / rate limit | **Valkey 8** | BSD-3-Clause | Redis-protocol, Linux Foundation governed | Redis 7.4+/8 (RSAL/SSPL/AGPL) |
| Event bus / kill-switch fan-out | **NATS + JetStream** | Apache-2.0 | sub-ms core pub/sub for <100 ms halt; JetStream for durable telemetry; CNCF retained the project (2025 agreement) | Kafka (heavier for edge/air-gap) |
| Policy engine | **OPA** (embedded Go SDK) + **Regal** lint | Apache-2.0 | RBAC+ABAC, tool risk, promotion gates, license gate; 100 % rule coverage measurable | Cedar (good, but second policy language) |
| Identity (OIDC IdP) | **Any enterprise IdP**; bundle **Keycloak** for air-gap | Apache-2.0 | SURYA is an OIDC RP; Keycloak only when no IdP exists | Zitadel v3 (AGPL-3.0), Authentik (proprietary EE dir) |
| Workload identity | **SPIFFE/SPIRE** | Apache-2.0 | short-lived X.509/JWT SVIDs per service/sandbox, no static creds | — |
| Dynamic secrets | **SURYA Secret Broker** (in-house, Go) with backends: Postgres dynamic roles, OAuth 2.0 Token Exchange (RFC 8693), SPIRE SVIDs, PKCS#11 KEK | (ours) Apache-2.0 | 60–300 s task-scoped leases, revocable by kill switch | HashiCorp Vault (BUSL-1.1); **OpenBao (MPL-2.0) — not on allowlist, offered only as an optional external adapter (Decision D2)** |
| Key custody | **PKCS#11** (HSM in prod, **SoftHSM2** for dev/air-gap) | BSD-2-Clause | signing keys for prompts, bundles, Agent Cards, audit anchors | cloud KMS only as optional plugin |
| Signing / provenance | **Sigstore cosign** (keyed/offline mode), in-toto attestations, **go-jose v4**, RFC 8785 JCS | Apache-2.0 | commit-SHA bundles, JWS Agent Cards (A2A v1.0 §8.4) | — |
| Sandbox runtime | **gVisor** (`runsc`) default; **Kata Containers** for VM-grade isolation | Apache-2.0 | per-task ephemeral sandboxes on K8s (RuntimeClass) *and* single-node compose | Firecracker (Apache-2.0) as Kata backend |
| Network micro-segmentation | K8s NetworkPolicy via **Cilium** (BPF code dual GPL-2.0/BSD-2 — we elect BSD-2) + SURYA egress proxy (Go, L7 allowlist) | Apache-2.0 / BSD-2 | default-deny, task-scoped `IP:port` | Calico OSS (Apache-2.0) acceptable alternative |
| Edge / L7 gateway | **Envoy** + `ext_authz` → OPA | Apache-2.0 | routes MCP 2026-07-28 `Mcp-Method`/`Mcp-Name` headers without body parsing; JWT validation | — |
| Object storage | **SeaweedFS** (S3 API); any S3-compatible store | Apache-2.0 | artifact bundles, sandbox scratch, tenant-prefixed | MinIO (AGPL-3.0), Garage (AGPL-3.0) |
| Telemetry pipeline | **OpenTelemetry** SDK + Collector (GenAI semconv) | Apache-2.0 | vendor-neutral traces/metrics/logs | — |
| Traces | **Jaeger v2** | Apache-2.0 | OTel-native | Tempo (AGPL-3.0) |
| Metrics | **Prometheus** | Apache-2.0 | — | Mimir (AGPL-3.0) |
| Logs / trace search at scale | **OpenSearch** (optional) | Apache-2.0 | — | Loki (AGPL-3.0), Elasticsearch (ELv2/SSPL/AGPL) |
| Dashboards | **Perses** (CNCF) + SURYA console | Apache-2.0 | dashboards-as-code | Grafana (AGPL-3.0) |
| LLM serving (local) | **vLLM**, **Ollama**, **llama.cpp** | Apache-2.0 / MIT / MIT | OpenAI-compatible endpoints, air-gap | — |
| LLM gateway / router | **SURYA LLM Gateway** (in-house, Go) | (ours) | partitioned caching, trust-aware routing, kill-switch hooks need to be inside the hot path | LiteLLM (MIT core but proprietary `enterprise/` dir) |
| Default open weights | Qwen3 / gpt-oss / Granite / Mistral-Apache tiers | Apache-2.0 | model weights pass the gate | Llama, Gemma (custom licenses) |
| Circuit breaking | **sony/gobreaker**, `x/time/rate` | MIT / BSD-3 | Rule 5 | — |
| DB access | **pgx**, **sqlc**; migrations by a 60-line in-house runner (`internal/dbmigrate`) | MIT | typed SQL; fewer transitive deps than goose | goose (MIT) not needed |
| Packaging | **Helm**, **Kustomize**, Compose spec, **skopeo**, **oras** | Apache-2.0 | K8s + single-node + air-gap OCI bundles | — |

## 3. Verification & supply-chain tooling (all pinned + SHA-256 verified)

| Purpose | Tool | License | Replaces (forbidden) |
|---|---|---|---|
| Static analysis | `go vet`, **staticcheck** | BSD-3 / MIT | golangci-lint (GPL-3.0) |
| SAST | **gosec** | Apache-2.0 | Semgrep CE (LGPL-2.1) |
| Go vulns | **govulncheck** | BSD-3-Clause | — |
| Secret scanning | **gitleaks** | MIT | — |
| CVE / container / IaC scan | **Trivy** v0.77.0 (pinned by digest; see note) | Apache-2.0 | — |
| SBOM | **Syft** (CycloneDX + SPDX), **cyclonedx-gomod** | Apache-2.0 | — |
| License inventory | **go-licenses**, Syft + OPA gate | Apache-2.0 | — |
| Rego lint/test | **Regal**, `opa test --coverage` | Apache-2.0 | — |
| DAST | **OWASP ZAP**, **Nuclei** | Apache-2.0 / MIT | — |
| Load / latency benchmarks | **vegeta**, **ghz** | MIT / Apache-2.0 | k6 (AGPL-3.0) |
| Integration tests | **testcontainers-go** | MIT | — |
| E2E UI tests | **playwright-core** + `node:test` | Apache-2.0 / MIT | no browser download in CI install; Chromium pinned separately | Vitest 5 (depends on Vite, see above) |
| Formatting | **gofumpt**, `opa fmt`, Prettier | BSD-3 / Apache-2.0 / MIT | — |

**Trivy note:** Trivy's release pipeline was compromised in March 2026 (CVE-2026-33634 /
GHSA-69fq-xp46-6x23). We never use floating tags or the third-party GitHub Action; the binary is
installed from a pinned version and checked against a SHA-256 recorded in
[`scripts/tools.lock`](../../scripts/tools.lock). Same rule for every tool and for every GitHub
Action (pinned by full commit SHA).

## 4. Gate decisions (approved 2026-12-12, all as recommended)

- **D1 — License scope:** approve the scope table in §1, including `0BSD`/`CC0-1.0` and treating
  OS packages inside upstream third-party images as reported-not-failed.
- **D2 — Secrets backend:** in-house Secret Broker as the default (recommended). OpenBao is
  MPL-2.0 (weak copyleft, not on the allowlist); permit it only as an *optional, customer-supplied*
  external adapter that we never bundle? (Recommended: yes.)
- **D3 — Model weights:** apply the license gate to bundled model weights (recommended: yes).
- **D4 — Workflow engine:** Temporal (recommended) vs. DBOS (lighter, Postgres-only, less proven
  for multi-service HITL).
