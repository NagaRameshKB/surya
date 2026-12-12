-- Lease metadata only. The credential itself is never stored (Rule 7).
SET LOCAL ROLE surya_owner;

CREATE TABLE surya.secret_leases (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             uuid PRIMARY KEY,
  lease_digest   text NOT NULL CHECK (lease_digest ~ '^[0-9a-f]{64}$'),
  task_id        text NOT NULL,
  tool           text NOT NULL,
  target         text NOT NULL,
  backend        text NOT NULL,
  issued_at      timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  revoked_at     timestamptz,
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  CHECK (expires_at - issued_at BETWEEN interval '60 seconds' AND interval '300 seconds')
);
CREATE INDEX secret_leases_active ON surya.secret_leases (tenant_id, environment_id, expires_at)
  WHERE revoked_at IS NULL;
ALTER TABLE surya.secret_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.secret_leases FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.secret_leases
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());

GRANT SELECT, INSERT ON surya.secret_leases TO surya_app;
GRANT UPDATE (revoked_at) ON surya.secret_leases TO surya_app;
