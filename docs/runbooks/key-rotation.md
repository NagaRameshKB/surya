# Key rotation

All signing keys are Ed25519; configs hold **public** keys in keyrings (`id -> base64 key`), so
a new key is added beside the old one, used, and the old one removed later. Private keys live
only in environment variables (compose) or Kubernetes Secrets (Helm).

Generate a keypair without writing the private key to disk:

```sh
der=$(openssl genpkey -algorithm ed25519 -outform DER | base64 -w0)
seed=$(echo "$der" | base64 -d | tail -c 32 | base64)                                    # secret
pub=$(echo "$der" | base64 -d | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | base64)
```

The gateway refuses to start if the seed does not match the public key listed under its id.

## Halt key

Signs kill-switch state in NATS KV; both gateways verify it with `killswitch.public_keys`.

1. Add `"halt:site-2": "<pub>"` to `killswitch.public_keys` in **both** `gateway.yaml` and
   `agentgw.yaml`; roll both gateways (the old key still verifies existing state).
2. Set `signing_key_id: halt:site-2` and the new seed in `SURYA_HALT_SEED`; roll `surya-agentgw`.
3. Write a fresh state signed by the new key: run the [drill](killswitch-drill.md) (halt and a
   two-person lift). Until that, the current state is signed by the old key.
4. Remove `halt:site-1` from both keyrings and roll. A state still signed by a removed key fails
   verification, and the gateways then treat the platform as halted (fail closed), so step 3
   is not optional.

## Release key (bundles, prompts, tool manifests)

`release.key_id` / `release.signing_key_env` sign; `tool_keys` verify. Add the new public key to
`tool_keys`, switch `release.key_id` and the seed, roll, then re-promote or re-release so every
active binding is signed by the new key. Remove the old id only when no active prompt or tool
manifest is signed by it; a verification failure aborts the load (invariant 4).

## A2A card key

`a2a.card_kid` / `card_key_env`: publish the new card (new kid), keep the old kid published to
peers until their cached cards expire, then drop it.

## Cache KEK (`SURYA_KEK`)

The KEK wraps one data key per tenant environment (`surya.tenant_data_keys`). The gateway names
it `env:<kek_env lowercased>`, and rows wrapped under any other KEK id, or a different key
under the same id, cannot be unwrapped. There is no online re-wrap in this release. The cache is
a cache, so rotation is a flush; lookups that cannot unwrap are misses (safe path), never errors.

1. Change `SURYA_KEK` (and optionally rename `kek_env`), roll `surya-gw`.
2. As the DBA, delete the old data keys and entries so new ones are created under the new KEK:
   ```sql
   BEGIN;
   DELETE FROM surya.llm_cache;
   DELETE FROM surya.tenant_data_keys;
   COMMIT;
   ```
   Without step 2 the cache stays disabled for existing environments (every lookup misses and
   every store fails with `cache: key unavailable` in the log).

## Cache partition key (`SURYA_CACHE_KEY`)

It is part of the HMAC partition key, so a new key simply makes every old entry unreachable.
Rotate it, roll `surya-gw`, and run the same `DELETE FROM surya.llm_cache` to reclaim space.

## Database role passwords

```sql
ALTER ROLE surya_app PASSWORD '...';   -- use \password in psql to keep it out of history
```
Update `SURYA_DB_DSN` (or the `db-dsn` Secret key) and roll both gateways. Existing
connections stay open until the pods restart.

## TLS

Certificates are read at start: replace `tls.crt`/`tls.key` (or the `surya-tls` Secret) and
roll the gateways. Console users only need to sign in again.

Single-node internal PKI (NATS, PostgreSQL): certificates last 397 days. Bring the CA key back
online, issue a new set into a new directory (`sudo ./make-pki.sh pki-2027`), swap it in for
`deploy/compose/pki`, restart `postgres`, `nats` and the gateways, then move the CA key offline
again. To change the CA itself, issue the new set and restart everything in one window: the
gateways trust only `pki/ca.crt`.

## OIDC signing keys

Rotated at the IdP. The gateways refetch JWKS on an unknown `kid`; publish the new key in the
IdP's JWKS before it signs with it. To change the signature algorithm (for example RS256 to
ES256), add the new one to `oidc.algorithms` first, switch the IdP, then remove the old one.
