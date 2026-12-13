# Decision-trace and run retention

`surya.trace_events` and `surya.agent_runs` are insert-only for the application role
(`surya_app` holds SELECT and INSERT, nothing else), so the gateways can never edit or remove a
trace. Retention is therefore an administrative job run as the DBA. The default retention is
**30 days**; set yours from the site's records policy. The audit ledger
(`surya.audit_records`) is **not** purged by this job: it is append-only by trigger, and its
retention is a separate legal decision.

## Purge

Run as the DBA (`SURYA_ADMIN_DSN`), for example nightly from the site scheduler:

```sql
BEGIN;
-- traces older than the window
DELETE FROM surya.trace_events WHERE occurred_at < now() - interval '30 days';
-- finished runs older than the window that no longer have traces
DELETE FROM surya.agent_runs r
 WHERE r.finished_at IS NOT NULL
   AND r.finished_at < now() - interval '30 days'
   AND NOT EXISTS (SELECT 1 FROM surya.trace_events t
                    WHERE t.tenant_id = r.tenant_id AND t.environment_id = r.environment_id
                      AND t.run_id = r.id);
COMMIT;
```

`trace_events_age` indexes `occurred_at`, so the first statement does not scan the table.
Runs still in progress (`finished_at IS NULL`) are never removed.

## Per-tenant retention

To keep one tenant longer, add `AND tenant_id <> '<uuid>'` to both statements and run a
second pass with that tenant's interval.

## Exported traces

Traces exported over OTLP (when `otel` is configured) are retained by the collector's own
backend; apply the same window there. Both copies are already redacted before they leave
the gateway.

## Evidence

Record the row counts the two `DELETE` statements report in the change log. The purge itself
is not in the audit ledger, because it runs outside the gateways.
