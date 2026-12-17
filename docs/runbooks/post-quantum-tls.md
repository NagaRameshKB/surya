# Post-quantum TLS

Every SURYA link is TLS 1.3 only. Key exchange prefers the hybrid post-quantum groups
(X25519MLKEM768 first), which protects recorded traffic against later decryption by a quantum
computer ("harvest now, decrypt later"). Design: [docs/design/post-quantum-tls.md](../design/post-quantum-tls.md).

## The setting

`post_quantum_tls` in `gateway.yaml` and `agentgw.yaml` (the operator CLI reads
`SURYA_POST_QUANTUM_TLS`):

| Value | What it does |
|---|---|
| `preferred` (default) | TLS 1.3 only on every link. Hybrid post-quantum key exchange when the peer offers it, classical (X25519, P-256) otherwise. Plaintext stays possible where the config allows it (for example a cluster-internal `http://` model). |
| `required` | Hybrid post-quantum key exchange only: a peer without it fails the handshake. No plaintext except to loopback; the gateways refuse to start with a plaintext listener, a `nats://` URL, a plaintext Temporal link or a DSN without TLS to a non-local host. |

What it covers: the two gateway listeners, the database pool, NATS (kill switch and governor),
the Temporal client, the sandbox Kubernetes API, and every outbound HTTPS client (model
providers, OIDC discovery and JWKS, OTLP export, token exchange, A2A peers).

## Check the peers

Run from a host on the same network as the gateways (results through a TLS-intercepting proxy
describe the proxy, not the peer):

```sh
surya tls check --ca /etc/surya/pki/ca.crt \
  postgres://postgres:5432 nats://nats:4222 tls://temporal:7233 \
  https://idp.example.internal:443 https://api.anthropic.com:443 https://api.openai.com:443
```

Each line says the TLS version, the negotiated group and whether it is post-quantum. Add
`--required` to see exactly what `required` mode would refuse (exit 1 if anything fails).

## What each peer needs

| Peer | Post-quantum when | Notes |
|---|---|---|
| NATS | nats-server 2.11 or later (Go 1.24+) | Offers X25519MLKEM768 first by default. |
| PostgreSQL | PostgreSQL 18+ on OpenSSL 3.5+, with `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` | PostgreSQL 16 and 17 offer the single curve in `ssl_ecdh_curve` (default `prime256v1`) and reject hybrid group names, so they are classical whatever their OpenSSL. PostgreSQL 18's default `ssl_groups` is `X25519:prime256v1`, also classical, so the hybrid group must be listed first. The shipped compose service and Helm values already do this and set `database_post_quantum_tls: required`, which makes only the database link hybrid-only while the rest of the process stays on `post_quantum_tls`; `make check-pg-pq` proves the shipped image in CI. A site on an older PostgreSQL sets `database_post_quantum_tls: preferred` (allowed only while `post_quantum_tls` is `preferred`) until `surya tls check --required postgres://...` passes. |
| Temporal | frontend built with Go 1.24+ | Set `temporal.tls`; `required` refuses a plaintext Temporal link. |
| Kubernetes API (sandbox) | Kubernetes 1.33+ (Go 1.24+) | |
| OIDC provider | its TLS terminator supports X25519MLKEM768 | Many IdPs sit behind a CDN or load balancer: check that, not the IdP. |
| Model providers | their edge supports X25519MLKEM768 | Check with `surya tls check`; local models over `http://` on loopback are allowed in both modes. A local model server without TLS (Ollama) goes behind `surya tls-relay` in its network namespace, as `deploy/compose` does; give the model a `tls` block (`ca_file`, client `cert_file`/`key_file`). |

Login tokens themselves are still signed with classical algorithms (RS256, ES256, EdDSA):
post-quantum JOSE signatures are not standardised yet (issue 11). `oidc.algorithms` narrows
what the gateways accept today and is where a post-quantum algorithm will be added.

## Moving to `required`

1. `surya tls check --required` passes for every peer above.
2. Every listener has a `tls` block (or binds to `127.0.0.1` behind a sidecar that terminates
   TLS), NATS URLs are `tls://`, DSNs use `sslmode=verify-full`, `temporal.tls` is set.
3. Set `post_quantum_tls: required` on one gateway replica, roll it, watch for handshake
   errors in its log, then roll the rest. To roll back, set `preferred` and roll again.
