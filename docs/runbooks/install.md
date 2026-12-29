# Install

## Prerequisites

- An OIDC provider that issues `iss`, `sub`, `aud`, `acr`, roles and the SURYA tenant and
  environment claims (`docs/milestones/M1-design.md`). Register two audiences (`surya-gw`,
  `surya-agentgw`), a third (`surya-launch`) if people launch agents that run outside SURYA
  ([register-agent.md](register-agent.md)), and one **public** client for the console (`surya-console`, authorization
  code + PKCE S256, redirect `https://<agentgw-host>/console/`).
- TLS certificates for both gateways. The console needs a secure context: PKCE uses WebCrypto,
  which browsers expose only over HTTPS (or `localhost`).
- Container images by digest: either built here (`docker build --build-arg BIN=surya-agentgw .`)
  or loaded from the air-gap bundle ([airgap.md](airgap.md)).

## Secrets (generate on the operator's machine, never commit)

| Variable | What | How |
|---|---|---|
| `POSTGRES_PASSWORD` | superuser password (compose only) | `openssl rand -base64 32` |
| `TEMPORAL_DB_PASSWORD` | Temporal's own database role `surya_temporal` (compose only; never the superuser) | `openssl rand -base64 32` |
| `SURYA_ADMIN_DSN` | DSN of the database owner/superuser, migrations only | built from the above |
| `SURYA_DB_DSN` | DSN as `surya_app` (no RLS bypass) | password set in step 2 |
| `SURYA_KEK` | 32-byte cache key-encryption key, base64 | `openssl rand -base64 32` |
| `SURYA_CACHE_KEY` | 32-byte HMAC key for cache partitions, base64 | `openssl rand -base64 32` |
| `SURYA_HALT_SEED` | halt-signing seed (`surya keys generate`, hybrid post-quantum by default) | see [key-rotation.md](key-rotation.md#halt-key) |

One setting that is not a secret: `TEMPORAL_RETENTION` (compose only, default `7d`) is how long
Temporal keeps a finished workflow's history, as a duration such as `7d` or `72h`. The
`temporal-namespace` job applies it on every `docker compose up`, to new and existing installs.
Longer keeps failed runs inspectable for longer and uses more database space.

Put the halt **public** key in `killswitch.public_keys` of `agentgw.yaml` under the id named by
`signing_key_id`, and the release public key in `tool_keys`. Do the same for every
`public_keys` entry in `gateway.yaml`, and put the release public key in its `prompt_keys` too
(the agent gateway's workflow worker loads `gateway.yaml` and needs it to verify agent prompts). The shipped files carry the all-zero placeholder, which
the gateways refuse to load: it is a small-order point, against which forged signatures verify.

## Single node (compose)

1. Edit `deploy/compose/config/{gateway,agentgw}.yaml`: issuer, audiences, key ids and public
   keys, MCP servers, `console.client_id`. Put the TLS pair at `deploy/compose/config/tls/tls.{crt,key}`. Each gateway
   mounts its config file(s) and `config/tls` read-only under `/etc/surya`, file by file, so
   the `./pki` certificates can be mounted beside them.
   PostgreSQL is 18 (pgvector image) with data checksums on and hybrid post-quantum key exchange
   only (`database_post_quantum_tls: required` in both configs, `SURYA_POST_QUANTUM_TLS=required`
   for `migrate`), so both DSNs must use TLS as below.
   Issue the internal certificates (TLS 1.3 only), then move the CA key offline
   ([post-quantum-tls.md](post-quantum-tls.md)). Besides server certificates for NATS,
   PostgreSQL and Temporal, this issues one client certificate per gateway: NATS accepts only
   those (`CN=surya-agentgw` may write kill-switch state, `CN=surya-gw` may only watch it, see
   `config/nats.conf`), and Temporal requires a client certificate from the same CA:
   ```sh
   cd deploy/compose && sudo ./make-pki.sh && cd -   # writes deploy/compose/pki (git-ignored)
   ```
   It also issues `ollama-tls`, the certificate of the Ollama TLS relay: Ollama listens on
   loopback only, and `surya tls-relay` (service `ollama-tls`) serves it to the two gateways
   over TLS 1.3 with hybrid post-quantum groups and their client certificates.
   Both shipped configs set `post_quantum_tls: required`, which also covers OIDC discovery and
   JWKS. Check your IdP first; if it cannot negotiate a hybrid group, set
   `post_quantum_tls: preferred` in both configs (the database link stays `required`) and note
   that the IdP link is the one holding it back:
   ```sh
   surya tls check --required https://idp.example.internal:443
   ```
   Both DSNs then use TLS: append `sslmode=verify-full sslrootcert=/etc/surya/pki/ca.crt`
   (host `postgres`) to `SURYA_DB_DSN`, and `sslmode=verify-full sslrootcert=<path>/pki/ca.crt` to
   `SURYA_ADMIN_DSN`.
2. Start the data plane and migrate:
   ```sh
   export POSTGRES_PASSWORD=... TEMPORAL_DB_PASSWORD=... SURYA_ADMIN_DSN=... SURYA_DB_DSN=... \
          SURYA_KEK=... SURYA_CACHE_KEY=... SURYA_HALT_SEED=...
   docker compose -f deploy/compose/compose.yaml up -d postgres nats temporal-namespace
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
   Every environment except `dev` kinds starts by refusing agents that are not registered:
   [register-agent.md](register-agent.md), sections 4 and 5.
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

### Upgrading a compose install from before the Ollama TLS relay

1. Reissue the PKI into a fresh directory so it includes `ollama-tls` (`make-pki.sh` refuses to
   overwrite a CA): `sudo ./make-pki.sh pki.new && mv pki pki.old && mv pki.new pki`.
2. In site-edited configs, copy the new `models:` `base_url` and `tls` lines from the shipped
   `gateway.yaml`, and set `post_quantum_tls: required` in both configs after the IdP check above.
3. `docker compose up -d` recreates every service with the new certificates.

### Upgrading a compose install from before service authentication

Earlier compose files ran NATS and Temporal without client authentication and Temporal as the
database superuser. To move an existing install:

1. Issue the new certificates into a fresh directory and swap it in (`make-pki.sh` refuses to
   overwrite a CA): `sudo ./make-pki.sh pki.new && mv pki pki.old && mv pki.new pki`.
2. The init script only runs on an empty volume, so create Temporal's role yourself and hand
   it the Temporal databases, as the DBA (`\password surya_temporal` sets the password):
   ```sql
   CREATE ROLE surya_temporal LOGIN CREATEDB NOSUPERUSER NOCREATEROLE NOREPLICATION NOBYPASSRLS;
   ALTER DATABASE temporal OWNER TO surya_temporal;
   ALTER DATABASE temporal_visibility OWNER TO surya_temporal;
   ```
   Then, connected to each of those two databases (`\c temporal`, `\c temporal_visibility`),
   hand over the schema Temporal created as the superuser (`REASSIGN OWNED` cannot move objects
   of the bootstrap superuser):
   ```sql
   ALTER SCHEMA public OWNER TO surya_temporal;
   DO $$DECLARE r record; BEGIN
     FOR r IN SELECT format('ALTER TABLE public.%I OWNER TO surya_temporal', tablename) AS q
              FROM pg_tables WHERE schemaname = 'public' LOOP EXECUTE r.q; END LOOP;
     FOR r IN SELECT format('ALTER SEQUENCE public.%I OWNER TO surya_temporal', sequencename) AS q
              FROM pg_sequences WHERE schemaname = 'public' LOOP EXECUTE r.q; END LOOP;
     FOR r IN SELECT format('ALTER VIEW public.%I OWNER TO surya_temporal', viewname) AS q
              FROM pg_views WHERE schemaname = 'public' LOOP EXECUTE r.q; END LOOP;
   END$$;
   ```
3. Export `TEMPORAL_DB_PASSWORD`, update `config/` from this release (the `nats` blocks and
   `temporal.tls` name the client certificate), and `docker compose up -d`.

## Kubernetes (Helm)

1. Namespace with Pod Security `restricted`:
   `kubectl create ns surya && kubectl label ns surya pod-security.kubernetes.io/enforce=restricted`.
2. Create the Secrets named in `values.yaml` out of band (`surya-runtime`: `db-dsn`, `kek`,
   `cache-key`, `halt-seed`; `surya-admin`: `admin-dsn`; `surya-tls`; NATS creds), for example
   with `kubectl create secret generic surya-runtime --from-file=kek=/dev/stdin`.
3. Point `values.yaml` at your PostgreSQL, NATS and Temporal, and at the image digests. The
   values expect PostgreSQL 18+ with `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` and
   `database_post_quantum_tls: required`; on an older server set it to `preferred`. Use
   `tls://` for NATS (`nats.ca_file` for a private CA), `sslmode=verify-full` in the DSNs (with
   `required`, a DSN whose TLS verifies no certificate, such as `sslmode=require`, is refused), and
   `temporal.tls` for the Temporal frontend; `post_quantum_tls` is explained in
   [post-quantum-tls.md](post-quantum-tls.md).
   Give each gateway its own NATS user and never allow anonymous clients. Only the agentgw user
   may publish to `$KV.surya_halt_*`, `surya.halt.heartbeat`, `surya.halt.audit.>` (the
   durable halt-audit spool, stream `SURYA_HALT_AUDIT`) and `$KV.surya_console_streams.>`
   (console stream limits across replicas); the surya-gw user may only
   watch the `surya_halt_runs`/`surya_halt_agents`/`surya_halt_global` buckets and publish `surya.telemetry.>`.
   `deploy/compose/config/nats.conf` lists the exact subjects for both. Require mutual TLS (or
   an authorizer) on the Temporal frontend, and give Temporal its own non-superuser database role.
   Both gateways scale with a HorizontalPodAutoscaler on CPU (`gateway.autoscaling`,
   `agentgw.autoscaling`; minimum 2 and 3, maximum 10). It needs metrics-server; without it
   the HPA holds the minimum. Set `autoscaling.enabled: false` to use fixed `replicas`. A new
   pod gets traffic only once `/readyz` reports its halt plane synced.
4. `helm install surya deploy/helm/surya -n surya -f site-values.yaml`. The pre-install hook runs
   `surya db migrate`; set role passwords and create the tenant as in compose steps 2–3
   (`kubectl run` the `surya` image with `SURYA_ADMIN_DSN` from `surya-admin`).
5. Flip `killswitch.bootstrap` to `false` and `helm upgrade` once the first RESUMED state exists.
6. `make check-deploy` validates the chart and configs before any of this (lint, render,
   kubeconform, config schema load).
