# deploy/
- `../Dockerfile` one static image per binary (`--build-arg BIN=surya|surya-gw|surya-agentgw`),
  `FROM scratch`, non-root (65532), embedded tzdata; the trust store is mounted from the
  customer's CA bundle at runtime. The console is embedded from the committed `web/dist`.
- `compose/` single node (PostgreSQL + pgvector, NATS JetStream, Temporal, Ollama, both
  gateways, one-shot migration). Data services on an internal network. Secrets come from the
  operator's shell, never a file here.
- `helm/surya` Kubernetes chart: non-root, read-only root FS, capabilities dropped, seccomp
  RuntimeDefault, default-deny NetworkPolicies, PDBs, a pre-install/pre-upgrade migration Job,
  images by digest. Install into a namespace with Pod Security `restricted`.
- `airgap/` `bundle.sh` (binaries, images as OCI archives by digest, chart, vendored source,
  vulnerability DB mirrors, SBOMs, SHA256SUMS, optional cosign signature) and `verify.sh`.
- `agentgw/`, `gateway/` annotated example configurations; `github/` the keyless release workflow.

`make check-deploy` lints and renders the chart, validates it with kubeconform, checks the
compose file and loads every shipped configuration. Runbooks: `docs/runbooks/`.
