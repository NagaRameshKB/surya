# Disaster recovery

Targets to set per site (examples, not promises): RPO = WAL archive interval (minutes),
RTO = time to restore PostgreSQL plus one gateway rollout (under an hour on one node).

## Principles

- Fail closed: with any security dependency gone (PostgreSQL, NATS halt state, IdP keys,
  OPA policy) the gateways refuse governed work. `make test-chaos` proves this for NATS,
  PostgreSQL, Temporal and IdP outages. Do not "unblock" by disabling a control.
- Secrets are not in the backups. DR without the KEK, cache key and signing seeds still
  works: rotate them ([key-rotation.md](key-rotation.md)) and flush the cache.
- Promotion never rebuilds: after recovery, rebind environments to the same signed bundle
  digests (`GET /v1/releases`, `POST /v1/releases/rollback` to a known digest if needed).

## Scenarios

| Lost | Effect | Recover |
|---|---|---|
| one gateway pod | other replica serves (PDB keeps ≥1) | none; Kubernetes reschedules |
| NATS | all governed calls refused (fail closed); halts return ≥500 | restore NATS; if its data is gone, two-person lift |
| PostgreSQL | calls refused, no tool reached, console 503 | fail over to the replica or [restore](backup-restore.md); verify audit anchors |
| Temporal | new tasks 503; no leases issued; halts still work | restore Temporal DB; in-flight runs must be resubmitted |
| IdP | no new sessions; existing tokens valid until expiry | restore IdP; do not lengthen token TTLs as a workaround |
| whole site | — | new site from the [air-gap bundle](airgap.md) of the same version, restore PostgreSQL, verify anchors, rotate keys, two-person lift, rebind releases |

## Rebuilding a site

1. Verify and install the bundle of the **same** version ([airgap.md](airgap.md), [install.md](install.md));
   do not upgrade during DR.
2. Restore PostgreSQL and Temporal; verify each tenant's audit head against the off-site anchor.
3. Start gateways with `bootstrap: false`; they come up halted.
4. Rotate the halt key if the old seed may be compromised; then two-person lift.
5. Confirm environment bindings point at the expected bundle digests; run the eval gate
   before re-enabling prod writes if the release history was restored from an older backup.
6. Run the [kill-switch drill](killswitch-drill.md) and record the RTO actually achieved.
