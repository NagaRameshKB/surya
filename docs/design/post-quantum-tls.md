# Design: TLS 1.3 everywhere and configurable token algorithms

Issues: #8 (TLS 1.3 + hybrid post-quantum key exchange), #11 (post-quantum JWT/OIDC: do what
is possible today). Status: proposed in its pull request; the PR review is the approval gate.

## Problem

SURYA's TLS links used Go defaults: TLS 1.2 allowed, and the sandbox Kubernetes client pinned
`MinVersion: TLS12`. Go 1.27 already offers X25519MLKEM768 first, but nothing enforced TLS 1.3,
nothing refused a classical-only peer, and nothing told an operator which peers are
post-quantum. Traffic recorded today (prompts, tool output, halt signals, database rows) could be
decrypted later by a quantum computer if the key exchange is classical.

Token signatures (RS256/ES256/EdDSA) are not post-quantum, and JOSE has no standard
post-quantum algorithm yet (draft-ietf-jose-pq-composite-sigs). Only the allowlist can be made
configurable now.

## Decision

One package, `internal/tlspolicy`, decides how every link is protected. One setting,
`post_quantum_tls` (`preferred` default, `required`), set in both gateway configs (top level,
via the embedded `plane.Config`) and `SURYA_POST_QUANTUM_TLS` for the operator CLI.

| Link | Where | `preferred` | `required` |
|---|---|---|---|
| gateway listeners | `gwconfig.Server` | TLS 1.3 only | hybrid groups only; no plaintext listener unless loopback |
| outbound HTTPS (models, OIDC/JWKS, OTLP, token exchange, A2A) | `HardenDefaultTransport` | TLS 1.3 only | hybrid only; `http://` only to loopback (checked in `Transport.Proxy`, which runs for every request) |
| PostgreSQL | `Mode.Pool`, `Mode.Conn` | TLS attempts are TLS 1.3 | plaintext attempts to non-local hosts are dropped; none left = refuse |
| NATS | `plane.natsTLS` | `tls://` is TLS 1.3 | `nats://` only to loopback |
| Temporal | `temporal.tls` | TLS 1.3 when set | required unless loopback |
| sandbox Kubernetes API | `sandboxCluster` | TLS 1.3 (was 1.2) | hybrid only |

`required` sets `CurvePreferences` to X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024.
`preferred` leaves Go's default order (hybrids first, then X25519, P-256, P-384).

`oidc.algorithms` (both configs) narrows the accepted token algorithms. The schema and
`authn.Algs` accept only asymmetric JOSE algorithms; HS*, `none` and unknown names fail closed.
A post-quantum algorithm is added to `authn.SupportedAlgs` once it is standardised and
go-oidc/go-jose support it.

`surya tls check` probes peers (`https`/`tls`, `postgres` via SSLRequest, `nats` via INFO) and
reports version, group and post-quantum status, so operators can see what `required` would
refuse before turning it on.

Single-node compose now runs NATS and PostgreSQL with TLS 1.3 certificates from a local CA
(`deploy/compose/make-pki.sh`); gateways get only the CA certificate. Ollama stayed plaintext on
the internal network, which `preferred` allows; since issue #45 it is behind a TLS relay and
Compose runs `required` ([oss-08-correctness-gaps.md](oss-08-correctness-gaps.md)).

## Threats (STRIDE)

| Threat | Mitigation | Test |
|---|---|---|
| Information disclosure: harvest-now-decrypt-later on any link | hybrid ML-KEM groups first; `required` refuses classical | `TestHandshakes`, `TestNATSHandshakeIsPostQuantum`, `TestServeTLSUsesThePolicy` |
| Tampering/disclosure: downgrade to TLS 1.2 | `MinVersion` TLS 1.3 on every config the policy builds | `TestHandshakes` (TLS 1.2 client refused) |
| Downgrade by misconfiguration (unknown mode, plaintext URL) | schema enums; `Parse` fails closed; `required` refuses plaintext links | `TestParse`, `TestNATSTLSOptions`, `TestApplyPG`, `TestTemporalTLS`, `TestRunRequiredPostQuantumTLS` |
| Spoofing: token signed with HS256 using a public key as secret, or `alg: none` | asymmetric-only allowlist, schema and code | `TestConfiguredAlgorithms` |
| Denial of service: `required` against a classical-only peer | intended fail-closed; `surya tls check --required` shows it first; runbook rollout one replica at a time | `TestPostgresLink` (classical server: required refuses) |
| Elevation via policy mutation | `Apply` clones its input; tests check the input is unchanged | `TestApplyKeepsTrustAndDoesNotMutate` |

## Limits (stated, not hidden)

- PostgreSQL with OpenSSL 3.0 negotiates TLS 1.3 with a classical group; `TestPostgresLink`
  records this against the local test server. Post-quantum needs PostgreSQL 18 or later
  (the `ssl_groups` setting, with a hybrid group listed) and OpenSSL 3.5 on the server.
  PostgreSQL 16 and 17 pin one elliptic curve through `ssl_ecdh_curve`, so they stay classical
  even on OpenSSL 3.5 (checked against `pgvector/pgvector:1.0.0-pg16`, Debian 13, OpenSSL 3.5).
- Certificates and token signatures remain classical (ECDSA/RSA/Ed25519): post-quantum
  authentication is issues #9, #10 (hybrid ML-DSA for SURYA's own signatures) and #11.
- The gateway that the agent gateway embeds for Temporal workers uses the agent gateway's
  setting; its own `post_quantum_tls` value is not consulted in that process.
