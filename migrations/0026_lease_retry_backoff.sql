-- Retries of a revocation that its backend has not confirmed back off per lease. Before, every
-- sweep took the oldest 100 of an environment, so leases that can never be revoked (their backend
-- left the configuration, the KEK changed) kept later ones from ever being retried, and kept their
-- environment due in every sweep. next_retry_at is null for rows from before this migration: due now.
GRANT CREATE ON SCHEMA surya TO surya_reaper; -- to replace its function; revoked again below

SET LOCAL ROLE surya_owner;
ALTER TABLE surya.secret_leases
  ADD COLUMN revoke_attempts int NOT NULL DEFAULT 0,
  ADD COLUMN next_retry_at timestamptz;
GRANT UPDATE (revoke_attempts, next_retry_at) ON surya.secret_leases TO surya_app;

GRANT SELECT (next_retry_at) ON surya.secret_leases TO surya_reaper;
ALTER POLICY reaper_due_leases ON surya.secret_leases
  USING ((revoked_at IS NULL AND expires_at <= now())
      OR (revoked_at IS NOT NULL AND backend_revoked_at IS NULL AND coalesce(next_retry_at <= now(), true)));

-- At most max_scopes (1..1000) scopes with due work, the longest due first.
SET LOCAL ROLE surya_reaper;
CREATE OR REPLACE FUNCTION surya.due_lease_scopes(max_scopes int)
  RETURNS TABLE (tenant_id uuid, environment_id uuid, kind text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, surya
  AS $$
    SELECT e.tenant_id, e.id, e.kind
    FROM surya.environments e
    JOIN (SELECT l.tenant_id, l.environment_id,
                 min(CASE WHEN l.revoked_at IS NULL THEN l.expires_at ELSE coalesce(l.next_retry_at, l.revoked_at) END) AS due
          FROM surya.secret_leases l GROUP BY l.tenant_id, l.environment_id) d
      ON d.tenant_id = e.tenant_id AND d.environment_id = e.id
    ORDER BY d.due
    LIMIT least(greatest(max_scopes, 1), 1000)
  $$;
SET LOCAL ROLE surya_owner;
REVOKE CREATE ON SCHEMA surya FROM surya_reaper;
