-- Append-only, per-tenant SHA-256 hash-chained audit ledger (Rule 17).
-- The chain is computed here, under a per-tenant advisory lock, so concurrent writers cannot
-- fork it; internal/audit recomputes the same preimage independently to verify.
SET LOCAL ROLE surya_owner;

CREATE TABLE surya.audit_records (
  tenant_id      uuid NOT NULL REFERENCES surya.tenants (id),
  seq            bigint NOT NULL,
  environment_id uuid,
  occurred_at    timestamptz NOT NULL,
  event_type     text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_.-]{0,127}$'),
  actor          text NOT NULL CHECK (length(actor) BETWEEN 1 AND 512 AND actor !~ '\n'),
  payload        text NOT NULL CHECK (payload IS JSON OBJECT),
  prev_hash      char(64) NOT NULL,
  hash           char(64) NOT NULL,
  PRIMARY KEY (tenant_id, seq),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);

CREATE FUNCTION surya.audit_chain() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog, surya
AS $$
DECLARE
  last_seq  bigint;
  last_hash text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('surya.audit:' || NEW.tenant_id::text, 0));
  SELECT r.seq, r.hash INTO last_seq, last_hash
    FROM surya.audit_records r WHERE r.tenant_id = NEW.tenant_id
    ORDER BY r.seq DESC LIMIT 1;
  NEW.seq         := COALESCE(last_seq, 0) + 1;
  NEW.prev_hash   := COALESCE(last_hash, repeat('0', 64));
  NEW.occurred_at := date_trunc('microseconds', clock_timestamp());
  NEW.hash := encode(sha256(convert_to(
      NEW.prev_hash || E'\n' ||
      NEW.seq::text || E'\n' ||
      NEW.tenant_id::text || E'\n' ||
      COALESCE(NEW.environment_id::text, '') || E'\n' ||
      ((extract(epoch FROM NEW.occurred_at) * 1000000)::bigint)::text || E'\n' ||
      NEW.event_type || E'\n' ||
      NEW.actor || E'\n' ||
      NEW.payload, 'UTF8')), 'hex');
  RETURN NEW;
END
$$;

CREATE FUNCTION surya.audit_immutable() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog
AS $$
BEGIN
  RAISE EXCEPTION 'surya.audit_records is append-only (% rejected)', TG_OP
    USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER audit_chain BEFORE INSERT ON surya.audit_records
  FOR EACH ROW EXECUTE FUNCTION surya.audit_chain();
CREATE TRIGGER audit_no_update_delete BEFORE UPDATE OR DELETE ON surya.audit_records
  FOR EACH ROW EXECUTE FUNCTION surya.audit_immutable();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON surya.audit_records
  FOR EACH STATEMENT EXECUTE FUNCTION surya.audit_immutable();

ALTER TABLE surya.audit_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.audit_records FORCE ROW LEVEL SECURITY;
-- Reads cover the whole tenant chain (verification needs every link); writes must also match
-- the caller's environment so one environment cannot forge another's events.
CREATE POLICY tenant_read ON surya.audit_records FOR SELECT
  USING (tenant_id = surya.current_tenant());
CREATE POLICY tenant_env_append ON surya.audit_records FOR INSERT
  WITH CHECK (tenant_id = surya.current_tenant()
              AND (environment_id IS NULL OR environment_id = surya.current_environment()));

REVOKE ALL ON FUNCTION surya.audit_chain(), surya.audit_immutable() FROM PUBLIC;
GRANT SELECT, INSERT ON surya.audit_records TO surya_app;
GRANT SELECT ON surya.audit_records TO surya_auditor;
GRANT SELECT ON surya.tenants TO surya_auditor;
