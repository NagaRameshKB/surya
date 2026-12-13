# Install

## Prerequisites

- An OIDC provider that issues `iss`, `sub`, `aud`, `acr`, roles and the SURYA tenant and
  environment claims (`docs/milestones/M1-design.md`). Register two audiences (`surya-gw`,
  `surya-agentgw`) and one **public** client for the console (`surya-console`, authorization
  code + PKCE S256, redirect `https://<agentgw-host>/console/`).
- TLS certificates for both gateways. The console needs a secure context: PKCE uses WebCrypto,
  which browsers expose only over HTTPS (or `localhost`).
- Container images by digest: either built here (`docker build --build-arg BIN=surya-agentgw .`)
  or loaded from the air-gap bundle ([airgap.md](airgap.md)).

## Secrets (generate on the operator's machine, never commit)

| Variable | What | How |
|---|---|---|
| `POSTGRES_PASSWORD` | superuser password (compose only) | `openssl rand -base64 32` |
| `SURYA_ADMIN_DSN` | DSN of the database owner/superuser, migrations only | built from the above |
| `SURYA_DB_DSN` | DSN as `surya_app` (no RLS bypass) | password set in step 2 |
| `SURYA_KEK` | 32-byte cache key-encryption key, base64 | `openssl rand -base64 32` |
| `SURYA_CACHE_KEY` | 32-byte HMAC key for cache partitions, base64 | `openssl rand -base64 32` |
| `SURYA_HALT_SEED` | halt-signing seed (`surya keys generate`, hybrid post-quantum by default) | see [key-rotation.md](key-rotation.md#halt-key) |

Put the halt **public** key in `killswitch.public_keys` of `agentgw.yaml` under the id named by
`signing_key_id`, and the release public key in `tool_keys`.

## Single node (compose)

1. Edit `deploy/compose/config/{gateway,agentgw}.yaml`: issuer, audiences, key ids and public
   keys, MCP servers, `console.client_id`. Put the TLS pair at `deploy/compose/config/tls/tls.{crt,key}` (mounted
   read-only as `/etc/surya`).
   PostgreSQL is 18 (pgvector image) with data checksums on and hybrid post-quantum key exchange
   only (`database_post_quantum_tls: required` in both configs, `SURYA_POST_QUANTUM_TLS=required`
   for `migrate`), so both DSNs must use TLS as below.
   Issue the internal TLS certificates for NATS and PostgreSQL (TLS 1.3 only), then move the
   CA key offline ([post-quantum-tls.md](post-quantum-tls.md)):
   ```sh
   cd deploy/compose && sudo ./make-pki.sh && cd -   # writes deploy/compose/pki (git-ignored)
   ```
   Both DSNs then use TLS: append `sslmode=verify-full sslrootcert=/etc/surya/pki/ca.crt`
   (host `postgres`) to `SURYA_DB_DSN`, and `sslmode=verify-full sslrootcert=<path>/pki/ca.crt` to
   `SURYA_ADMIN_DSN`.
2. Start the data plane and migrate:
   ```sh
   export POSTGRES_PASSWORD=... SURYA_ADMIN_DSN=... SURYA_DB_DSN=... SURYA_KEK=... \
          SURYA_CACHE_KEY=... SURYA_HALT_SEED=...
   docker compose -f deploy/compose/compose.yaml up -d postgres nats temporal
   docker compose -f deploy/compose/compose.yaml run --rm migrate   # runs `surya db migrate`
   ```
   Set the login passwords of the runtime roles as the DBA (the migration creates the roles
   without passwords):
   ```sql
   ALTER ROLE surya_app PASSWORD '...';      -- \password surya_app in psql avoids shell history
   ALTER ROLE surya_auditor PASSWORD '...';
   ```
3. Create the first tenant and its environments (a `prod` environment is created with
   `requires_approval_for_write`, so writes there pause for HITL):
   ```sh
   surya db create-tenant --name acme --env dev=dev --env staging=testing --env prod=prod
   ```
   It prints `tenant acme <uuid>` and one `environment <name> (<kind>) <uuid>` line each.
   Map those ids into the IdP's tenant/environment claims.
4. Start the gateways. `killswitch.bootstrap: true` publishes the first signed RESUMED state;
   until then every governed call is refused (fail closed).
   ```sh
   docker compose -f deploy/compose/compose.yaml up -d surya-gw surya-agentgw
   ```
5. Set `bootstrap: false` in `agentgw.yaml` and restart `surya-agentgw`. Bootstrap never
   overwrites an existing halt history, but if the NATS halt buckets were ever lost, a restart
   with bootstrap on would publish RESUMED with no human confirmation. With it off, a lost
   bucket stays halted until two operators lift it.
6. Smoke test: open `https://<host>:8444/console/`, sign in, check Mission Control loads and
   `GET /v1/halts/status` reports not halted. Run the [kill-switch drill](killswitch-drill.md).
7. Check every TLS peer with `surya tls check` ([post-quantum-tls.md](post-quantum-tls.md)).

## Kubernetes (Helm)

1. Namespace with Pod Security `restricted`:
   `kubectl create ns surya && kubectl label ns surya pod-security.kubernetes.io/enforce=restricted`.
2. Create the Secrets named in `values.yaml` out of band (`surya-runtime`: `db-dsn`, `kek`,
   `cache-key`, `halt-seed`; `surya-admin`: `admin-dsn`; `surya-tls`; NATS creds), for example
   with `kubectl create secret generic surya-runtime --from-file=kek=/dev/stdin`.
3. Point `values.yaml` at your PostgreSQL, NATS and Temporal, and at the image digests. The
   values expect PostgreSQL 18+ with `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` and
   `database_post_quantum_tls: required`; on an older server set it to `preferred`. Use
   `tls://` for NATS (`nats.ca_file` for a private CA), `sslmode=verify-full` in the DSNs, and
   `temporal.tls` for the Temporal frontend; `post_quantum_tls` is explained in
   [post-quantum-tls.md](post-quantum-tls.md).
4. `helm install surya deploy/helm/surya -n surya -f site-values.yaml`. The pre-install hook runs
   `surya db migrate`; set role passwords and create the tenant as in compose steps 2–3
   (`kubectl run` the `surya` image with `SURYA_ADMIN_DSN` from `surya-admin`).
5. Flip `killswitch.bootstrap` to `false` and `helm upgrade` once the first RESUMED state exists.
6. `make check-deploy` validates the chart and configs before any of this (lint, render,
   kubeconform, config schema load).
