-- Tenants, environments and environment-scoped agent deployments, all under FORCE RLS.
SET LOCAL ROLE surya_owner;

CREATE TABLE surya.tenants (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name       text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE surya.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON surya.tenants
  USING (id = surya.current_tenant()) WITH CHECK (id = surya.current_tenant());

CREATE TABLE surya.environments (
  tenant_id  uuid NOT NULL REFERENCES surya.tenants (id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  name       text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
  kind       text NOT NULL CHECK (kind IN ('dev', 'testing', 'custom', 'prod')),
  requires_approval_for_write boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, name),
  CHECK (kind <> 'prod' OR requires_approval_for_write)
);
ALTER TABLE surya.environments ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.environments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON surya.environments
  USING (tenant_id = surya.current_tenant()) WITH CHECK (tenant_id = surya.current_tenant());

-- Environment-scoped: a principal bound to `testing` never sees `prod` deployments.
CREATE TABLE surya.agent_deployments (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  agent          text NOT NULL,
  commit_sha     text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  bundle_digest  text NOT NULL CHECK (bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
  prompt_sha256  text NOT NULL CHECK (prompt_sha256 ~ '^[0-9a-f]{64}$'),
  deployed_at    timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  UNIQUE (tenant_id, environment_id, agent, commit_sha)
);
ALTER TABLE surya.agent_deployments ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.agent_deployments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.agent_deployments
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());

GRANT SELECT ON surya.tenants, surya.environments TO surya_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON surya.agent_deployments TO surya_app;
