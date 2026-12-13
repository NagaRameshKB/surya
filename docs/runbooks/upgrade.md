# Upgrade

Upgrades move images by digest and apply forward-only migrations. There is no down
migration: rolling back the schema means restoring a backup ([backup-restore.md](backup-restore.md)).

## Before

1. Read the release notes and the new `migrations/` files (`git diff <old>..<new> -- migrations`).
   Verify the image signatures as in [patching.md](patching.md) (releases come from
   `.github/workflows/release.yml`, with the chart's digests already set).
2. Take a backup and confirm it restores ([backup-restore.md](backup-restore.md)).
3. Record the audit head per tenant: `surya audit verify --tenant <uuid>` prints the head
   `<seq>:<hash>`; keep it as the anchor for after.
4. `make check-deploy` on the new chart/configs; air-gap sites verify the bundle first.

## Apply

**Compose**
```sh
export SURYA_VERSION=<new tag or digest> ...secrets as in install...
docker compose -f deploy/compose/compose.yaml pull     # or load from the bundle
docker compose -f deploy/compose/compose.yaml run --rm migrate
docker compose -f deploy/compose/compose.yaml up -d surya-gw surya-agentgw
```

**Helm**: `helm upgrade surya <chart> -n surya -f site-values.yaml`. The pre-upgrade hook
runs `surya db migrate` before any new pod starts; the PodDisruptionBudgets keep one replica of
each gateway serving while pods roll.

Migrations are additive in the current series, so old pods keep working against the new
schema while the rollout runs. A release that breaks that says so in its notes and needs a
global halt for the window ([killswitch-drill.md](killswitch-drill.md)).

## After

1. `surya audit verify --tenant <uuid> --expect-head <seq>:<hash>` for each tenant: the chain
   must still verify from the recorded anchor.
2. Console smoke test and `GET /v1/halts/status`.
3. Keep `killswitch.bootstrap: false`. An upgrade must never republish RESUMED over a halt.

## Promotion is not an upgrade

Agent and pack releases move between environments by promoting a signed bundle digest
(`POST /v1/releases/promotions`, then approve; `POST /v1/releases/rollback` to go back).
That never rebuilds anything and needs no platform upgrade (invariant 8).
