-- Agent registration, phase 1 (docs/design/agent-registration.md): a signed record per agent
-- and environment, and releases that replace only their own pack.
SET LOCAL ROLE surya_owner;

-- The registered agents of an environment. record is the agent.v1 document of the reviewed
-- bundle; the release key signs it together with its tenant, environment, pack and commit, and
-- every read verifies that signature.
CREATE TABLE surya.agent_registry (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  name           text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  pack_name      text NOT NULL CHECK (pack_name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  commit_sha     text NOT NULL CHECK (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  bundle_digest  text NOT NULL CHECK (bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
  record         text NOT NULL CHECK (record IS JSON OBJECT),
  key_id         text NOT NULL,
  signature      bytea NOT NULL CHECK (length(signature) IN (64, 3373)),
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
  registered_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, environment_id, name),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);

-- Each environment's current release of each pack.
CREATE TABLE surya.release_current (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  pack_name      text NOT NULL,
  release_id     uuid NOT NULL REFERENCES surya.release_history (id),
  PRIMARY KEY (tenant_id, environment_id, pack_name),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);

-- Pack and agent names belong to the repository that first released them, in every
-- environment of the tenant. Insert-only.
CREATE TABLE surya.release_names (
  tenant_id     uuid NOT NULL REFERENCES surya.tenants (id),
  kind          text NOT NULL CHECK (kind IN ('pack', 'agent')),
  name          text NOT NULL,
  repository_id bigint NOT NULL CHECK (repository_id > 0),
  claimed_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, kind, name)
);

-- The pack that released the row. NULL: registered outside a release, or dropped by its pack.
ALTER TABLE surya.agent_deployments ADD COLUMN pack_name text;
ALTER TABLE surya.tool_registry ADD COLUMN pack_name text;

-- Until now a release was the whole environment, so the latest release is the only current one
-- and every active tool belongs to its pack. The owner is subject to FORCE row security, so it
-- is lifted for the owner inside this transaction only; the ALTERs hold exclusive locks, and
-- surya_app stays subject to the policies throughout.
DO $$
DECLARE
  t text;
  touched text[] := ARRAY['release_history', 'release_bundles', 'github_bindings', 'agent_deployments', 'tool_registry'];
BEGIN
  FOREACH t IN ARRAY touched LOOP
    EXECUTE format('ALTER TABLE surya.%I NO FORCE ROW LEVEL SECURITY', t);
  END LOOP;

  INSERT INTO surya.release_current (tenant_id, environment_id, pack_name, release_id)
    SELECT DISTINCT ON (h.tenant_id, h.environment_id) h.tenant_id, h.environment_id, b.pack_name, h.id
    FROM surya.release_history h
    JOIN surya.release_bundles b ON b.tenant_id = h.tenant_id AND b.digest = h.digest
    ORDER BY h.tenant_id, h.environment_id, h.released_at DESC, h.id;

  UPDATE surya.agent_deployments d SET pack_name = b.pack_name
    FROM surya.release_bundles b WHERE b.tenant_id = d.tenant_id AND b.digest = d.bundle_digest;

  UPDATE surya.tool_registry r SET pack_name = c.pack_name
    FROM surya.release_current c
    WHERE c.tenant_id = r.tenant_id AND c.environment_id = r.environment_id AND r.status = 'active';

  INSERT INTO surya.release_names (tenant_id, kind, name, repository_id)
    SELECT DISTINCT ON (b.tenant_id, b.pack_name) b.tenant_id, 'pack', b.pack_name, g.repository_id
    FROM surya.release_bundles b
    JOIN surya.github_bindings g ON g.tenant_id = b.tenant_id AND g.id = b.binding_id
    ORDER BY b.tenant_id, b.pack_name, b.created_at, b.digest;

  INSERT INTO surya.release_names (tenant_id, kind, name, repository_id)
    SELECT DISTINCT ON (d.tenant_id, d.agent) d.tenant_id, 'agent', d.agent, g.repository_id
    FROM surya.agent_deployments d
    JOIN surya.release_bundles b ON b.tenant_id = d.tenant_id AND b.digest = d.bundle_digest
    JOIN surya.github_bindings g ON g.tenant_id = b.tenant_id AND g.id = b.binding_id
    ORDER BY d.tenant_id, d.agent, d.deployed_at, b.digest;

  FOREACH t IN ARRAY touched LOOP
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['agent_registry', 'release_current'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_env_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
      WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())', t);
  END LOOP;
END
$$;

ALTER TABLE surya.release_names ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.release_names FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON surya.release_names
  USING (tenant_id = surya.current_tenant()) WITH CHECK (tenant_id = surya.current_tenant());

GRANT SELECT, INSERT ON surya.agent_registry, surya.release_names TO surya_app;
GRANT UPDATE (pack_name, commit_sha, bundle_digest, record, key_id, signature, status, registered_at)
  ON surya.agent_registry TO surya_app;
GRANT SELECT, INSERT, DELETE ON surya.release_current TO surya_app;
GRANT UPDATE (release_id) ON surya.release_current TO surya_app;
GRANT UPDATE (pack_name) ON surya.tool_registry TO surya_app;
