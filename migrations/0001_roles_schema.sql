-- Roles, schema and scope helpers. Applied by an administrative connection only.
-- surya_owner owns every object (NOLOGIN); surya_app is the runtime role (no RLS bypass);
-- surya_auditor reads the audit ledger only.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'surya_owner') THEN
    CREATE ROLE surya_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'surya_app') THEN
    CREATE ROLE surya_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'surya_auditor') THEN
    CREATE ROLE surya_auditor LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
END
$$;

-- Defence in depth: these must never hold bypass attributes even if pre-created by an operator.
ALTER ROLE surya_owner NOSUPERUSER NOBYPASSRLS;
ALTER ROLE surya_app NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
ALTER ROLE surya_auditor NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;

CREATE SCHEMA surya AUTHORIZATION surya_owner;
REVOKE ALL ON SCHEMA surya FROM PUBLIC;
GRANT USAGE ON SCHEMA surya TO surya_app, surya_auditor;

SET LOCAL ROLE surya_owner;

-- NULL for an unset or empty GUC, so every RLS predicate compares against NULL and matches
-- nothing. A malformed value raises an error (fail closed).
CREATE FUNCTION surya.current_tenant() RETURNS uuid
  LANGUAGE sql STABLE SET search_path = pg_catalog
  AS $$ SELECT NULLIF(current_setting('surya.tenant_id', true), '')::uuid $$;

CREATE FUNCTION surya.current_environment() RETURNS uuid
  LANGUAGE sql STABLE SET search_path = pg_catalog
  AS $$ SELECT NULLIF(current_setting('surya.environment_id', true), '')::uuid $$;

REVOKE ALL ON FUNCTION surya.current_tenant(), surya.current_environment() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION surya.current_tenant(), surya.current_environment()
  TO surya_app, surya_auditor;
