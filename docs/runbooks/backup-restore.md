# Backup and restore

| Store | Holds | Loss means |
|---|---|---|
| PostgreSQL `surya` database | tenants, environments, registry, leases, audit ledger, cache, budgets, approvals, releases, runs, traces | everything; restore required |
| Temporal persistence (PostgreSQL `temporal`, `temporal_visibility` in compose; the compose superuser is `surya_admin`) | running workflow state | in-flight runs are lost; finished runs are still in `surya.agent_runs` |
| NATS JetStream (`natsdata` volume) | halt state (`surya_halt_runs`, `surya_halt_agents`, `surya_halt_global`, `surya_halt_lifts`), halt-audit spool (`SURYA_HALT_AUDIT`, events still waiting for the ledger), governor bus | platform is halted (fail closed) until two operators lift |
| Secrets (outside the platform) | KEK, cache key, halt/release seeds, DSNs | keep them in the site's secret store; they are not in any backup here |

## Back up

PostgreSQL (as the DBA; compose shown, use your managed backup elsewhere):

```sh
docker compose -f deploy/compose/compose.yaml exec -T postgres \
  pg_dump -U surya_admin -Fc surya > surya-$(date +%F).dump
docker compose -f deploy/compose/compose.yaml exec -T postgres \
  pg_dump -U surya_admin -Fc temporal > temporal-$(date +%F).dump
```

For point-in-time recovery, run PostgreSQL with WAL archiving (`archive_mode = on`) and take
base backups with `pg_basebackup`; the dumps above are the minimum.

Alongside every backup, record each tenant's audit head as the auditor:

```sh
SURYA_AUDIT_DSN=... surya audit verify --tenant <uuid>     # -> OK <n> records; head <seq>:<hash>
```

Store the head lines somewhere the database cannot reach (the change ticket, a WORM bucket).
They are the anchor that proves a restored ledger was not edited.

NATS halt state is small and is rebuilt by a drill, so it is not backed up; see "Restore".

## Restore

1. Stop both gateways (`docker compose stop surya-gw surya-agentgw`, or scale to 0).
2. Restore the databases as the DBA:
   ```sh
   pg_restore -U surya_admin --clean --if-exists -d surya surya-<date>.dump
   pg_restore -U surya_admin --clean --if-exists -d temporal temporal-<date>.dump
   ```
   Restoring needs the role definitions (`surya_owner`, `surya_app`, `surya_auditor`,
   `surya_reaper`); on a new cluster run `surya db migrate` against an empty database first,
   which creates them, then restore with `--clean`.
3. Verify every tenant's ledger against the recorded anchor:
   ```sh
   surya audit verify --tenant <uuid> --expect-head <seq>:<hash>
   ```
   Exit 3 means the ledger was tampered with: stop and follow [incident-response.md](incident-response.md).
4. If NATS state was lost too, the gateways come up halted (no verified RESUMED state). Keep
   `killswitch.bootstrap: false` and lift with two operators ([killswitch-drill.md](killswitch-drill.md)).
5. Start the gateways and run the console smoke test.

## What a restore loses

- Audit records written after the backup. Compare the restored head with the last anchor; the
  gap is the window to reconstruct from gateway logs and the OTLP collector.
- Issued secret leases (60–300 s) expire on their own; none outlives the restore.
- In-flight HITL approvals after the backup: requesters must ask again.
- Cache entries: harmless, they are recreated.

## Test

Restore into a scratch cluster each quarter and run `surya audit verify` there. A backup that
has never been restored is not a backup.
