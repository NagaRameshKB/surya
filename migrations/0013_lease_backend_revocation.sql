-- Secret lease revocation is two steps: the lease is marked revoked (and audited) first, then
-- the credential is revoked at its backend. backend_revoked_at records the second step, so a
-- backend failure leaves the lease revoked but unconfirmed and a later sweep retries it.
-- Rows revoked before this migration have no confirmation and are retried once; every
-- backend's revoke is idempotent (DROP ROLE IF EXISTS; a token already gone is a no-op).
SET LOCAL ROLE surya_owner;

ALTER TABLE surya.secret_leases ADD COLUMN backend_revoked_at timestamptz;
CREATE INDEX secret_leases_unconfirmed ON surya.secret_leases (tenant_id, environment_id, revoked_at)
  WHERE revoked_at IS NOT NULL AND backend_revoked_at IS NULL;
GRANT UPDATE (backend_revoked_at) ON surya.secret_leases TO surya_app;
