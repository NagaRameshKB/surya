# Design: swappable signatures and hybrid Ed25519 + ML-DSA-65

Issues: #9 (crypto agility), #10 (hybrid post-quantum signatures, halt state and release bundles
first). Status: proposed in its pull request; the PR review is the approval gate.

## Problem

SURYA's own signatures (halt state and heartbeats, release bundles, tool manifests, prompts) are
Ed25519 only, and Ed25519 is wired into the key format (`base64(32 bytes)`), the `Keyring` type
(`map[string]ed25519.PublicKey`), private-key parsing (`len(seed) == 32`) and the database
(`CHECK (length(signature) = 64)`). A future quantum computer could forge Ed25519 signatures,
and halts and release bundles are the two signatures whose forgery matters most: a forged
RESUMED state lifts a halt, a forged bundle promotes attacker content.

## Decision

`internal/registry/signing` becomes algorithm-agile. Keys carry their algorithm; the verifier
takes the algorithm from the trusted keyring entry, never from the signed artifact.

| Algorithm id | Public key text | Private seed text | Signature |
|---|---|---|---|
| `ed25519` | `base64(32)` (unchanged, also `ed25519:` prefix) | `base64(32)` | 64 bytes |
| `ed25519+mldsa65` | `ed25519+mldsa65:base64(32 ‖ 1952)` | `ed25519+mldsa65:base64(32 ‖ 32)` | `ed25519 (64) ‖ ML-DSA-65 (3309)` = 3373 bytes |

- Hybrid signing message: `"surya.<kind>.v1+ed25519+mldsa65\n" ‖ sha256hex(payload)`. The
  algorithm is in the domain string, so the Ed25519 half of a hybrid signature never verifies as a
  plain Ed25519 signature (no stripping), and vice versa.
- Hybrid verification requires **both** halves (AND). Security holds while either algorithm
  holds. ML-DSA-65 is FIPS 204 (Go `crypto/mldsa`, standard library, BSD-3-Clause).
- Unknown algorithm prefixes, wrong sizes and malformed keys fail closed at config load.
- Existing Ed25519 keys and signatures keep working unchanged; operators migrate key by key.

## Rollout order

1. **Halt state** (signed `SignedHalt`, heartbeats, lifts): `killswitch.public_keys` and
   `SURYA_HALT_SEED` accept the hybrid format. Bench target stays p99 < 100 ms.
2. **Release bundles**: `release.key_env` seed and `tool_keys`/trusted keys accept the hybrid
   format; bundles signed with a hybrid key carry 3373-byte signatures.
3. Tool manifests and prompts verify hybrid signatures already (same keyring); their signing
   side follows when publishers adopt hybrid keys. A2A agent cards (JWS) wait for a JOSE
   standard (issue 11).

Migration `0010` relaxes `length(signature) = 64` to `length(signature) IN (64, 3373)` on
`tool_registry`, `prompt_registry` and `release_bundles`.

## Threats (STRIDE)

| Threat | Mitigation | Test |
|---|---|---|
| Spoofing: forged halt/bundle by a quantum adversary | hybrid key requires a valid ML-DSA-65 signature too | `TestHybridRequiresBothHalves` |
| Tampering: strip the ML-DSA half, present the Ed25519 half | algorithm-specific domain string; key alg decides the check | `TestNoCrossAlgorithmReuse` |
| Downgrade: artifact claims a weaker algorithm | algorithm comes only from the trusted keyring | `TestKeyringDecidesAlgorithm` |
| Malformed or unknown key in config | parse fails closed | `TestParseKeys` |
| DoS: large signatures on the halt path | fixed sizes checked before verification; bench gate | `make bench-killswitch` |

## Out of scope

Post-quantum JWT (issue 11), A2A card JWS, TLS certificates (issue 8 handled key exchange only).
