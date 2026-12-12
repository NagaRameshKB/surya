# deploy/
- `compose/` single-node Compose / systemd (M1+)
- `helm/` Kubernetes chart (M1+)
- `airgap/` offline OCI + chart bundle tooling (skopeo/oras) and runbook (M6)
First-party images are built `FROM scratch` (static Go, embedded tzdata); the trust store is mounted from the customer's CA bundle at runtime.
