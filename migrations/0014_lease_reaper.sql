-- Lease reaper discovery (issue #45, docs/design/oss-08-correctness-gaps.md). The reaper has to
-- find every (tenant, environment) with expired or unconfirmed leases, which surya_app cannot
-- list under RLS. Nothing here bypasses RLS: a NOLOGIN, NOBYPASSRLS role sees only due lease
-- rows through its own policy and only the scope columns through column grants, and
-- surya.due_lease_scopes(), which runs as that role, returns only scope ids. The reaper then
-- revokes per scope inside tenancy.WithTx, under the ordinary tenant policies.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'surya_reaper') THEN
    CREATE ROLE surya_reaper NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
END
$$;
ALTER ROLE surya_reaper NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT;
GRANT USAGE ON SCHEMA surya TO surya_reaper;
-- Handing the function to surya_reaper needs SET ROLE membership for the owner and, for this
-- migration only, CREATE on the schema (revoked again at the end).
GRANT surya_reaper TO surya_owner WITH INHERIT FALSE;
GRANT CREATE ON SCHEMA surya TO surya_reaper;

SET LOCAL ROLE surya_owner;
-- The tenant policies (which apply to every role) call these; unset scope GUCs make them NULL.
GRANT EXECUTE ON FUNCTION surya.current_tenant(), surya.current_environment() TO surya_reaper;

GRANT SELECT (tenant_id, environment_id, expires_at, revoked_at, backend_revoked_at)
  ON surya.secret_leases TO surya_reaper;
CREATE POLICY reaper_due_leases ON surya.secret_leases FOR SELECT TO surya_reaper
  USING ((revoked_at IS NULL AND expires_at <= now())
      OR (revoked_at IS NOT NULL AND backend_revoked_at IS NULL));

GRANT SELECT (tenant_id, id, kind) ON surya.environments TO surya_reaper;
CREATE POLICY reaper_due_environments ON surya.environments FOR SELECT TO surya_reaper
  USING (EXISTS (SELECT 1 FROM surya.secret_leases l
                 WHERE l.tenant_id = environments.tenant_id AND l.environment_id = environments.id));

-- At most max_scopes (1..1000) scopes with due work, oldest expiry first.
CREATE FUNCTION surya.due_lease_scopes(max_scopes int)
  RETURNS TABLE (tenant_id uuid, environment_id uuid, kind text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, surya
  AS $$
    SELECT e.tenant_id, e.id, e.kind
    FROM surya.environments e
    JOIN (SELECT l.tenant_id, l.environment_id, min(l.expires_at) AS due
          FROM surya.secret_leases l GROUP BY l.tenant_id, l.environment_id) d
      ON d.tenant_id = e.tenant_id AND d.environment_id = e.id
    ORDER BY d.due
    LIMIT least(greatest(max_scopes, 1), 1000)
  $$;
ALTER FUNCTION surya.due_lease_scopes(int) OWNER TO surya_reaper;
REVOKE ALL ON FUNCTION surya.due_lease_scopes(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION surya.due_lease_scopes(int) TO surya_app;
REVOKE CREATE ON SCHEMA surya FROM surya_reaper;
