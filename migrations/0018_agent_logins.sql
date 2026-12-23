-- Agent registration, phase 2 (docs/design/agent-registration.md, sections 4 and 5): which login
-- an external agent uses, and whether an environment refuses callers without a registered agent.
SET LOCAL ROLE surya_owner;

-- Existing environments keep working as they did ('report'); a new one is closed unless its
-- creator says otherwise (internal/envmgr opens dev only).
ALTER TABLE surya.environments
  ADD COLUMN agent_registration text NOT NULL DEFAULT 'report' CHECK (agent_registration IN ('report', 'required')),
  -- The first tenant admin's request to go back to 'report'; a second one completes it.
  ADD COLUMN loosen_requested_by text,
  ADD COLUMN loosen_requested_at timestamptz,
  ADD CHECK ((loosen_requested_by IS NULL) = (loosen_requested_at IS NULL));
ALTER TABLE surya.environments ALTER COLUMN agent_registration SET DEFAULT 'required';

-- One login belongs to one agent. The release key signs the whole row, and every use verifies it.
CREATE TABLE surya.agent_logins (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  issuer         text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 255),
  subject        text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
  id             uuid NOT NULL DEFAULT gen_random_uuid(),
  agent          text NOT NULL,
  status         text NOT NULL CHECK (status IN ('pending', 'active')), -- pending: waits for a second person (prod)
  requested_by   text NOT NULL,
  confirmed_by   text NOT NULL DEFAULT '',
  key_id         text NOT NULL,
  signature      bytea NOT NULL CHECK (length(signature) IN (64, 3373)),
  created_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, environment_id, issuer, subject),
  UNIQUE (tenant_id, environment_id, id),
  FOREIGN KEY (tenant_id, environment_id, agent) REFERENCES surya.agent_registry (tenant_id, environment_id, name)
);
CREATE INDEX agent_logins_agent ON surya.agent_logins (tenant_id, environment_id, agent);

ALTER TABLE surya.agent_logins ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.agent_logins FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.agent_logins
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());

GRANT SELECT, INSERT, DELETE ON surya.agent_logins TO surya_app;
GRANT UPDATE (status, confirmed_by, key_id, signature) ON surya.agent_logins TO surya_app;
GRANT UPDATE (agent_registration, loosen_requested_by, loosen_requested_at) ON surya.environments TO surya_app;
