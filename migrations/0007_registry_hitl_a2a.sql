-- M3: signed tool and prompt registries, human-in-the-loop approvals, A2A tasks.
SET LOCAL ROLE surya_owner;

-- Authoritative tool risk per environment. Rows are written only after the manifest's
-- Ed25519 signature verified against a trusted key (internal/registry/tools).
CREATE TABLE surya.tool_registry (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  name           text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$'),
  server_url     text NOT NULL CHECK (server_url ~ '^https://'),
  access_mode    text NOT NULL CHECK (access_mode IN ('read', 'write')),
  destructive    boolean NOT NULL,
  requires_hitl  boolean NOT NULL,
  schema_sha256  text NOT NULL CHECK (schema_sha256 ~ '^[0-9a-f]{64}$'),
  manifest       text NOT NULL CHECK (manifest IS JSON OBJECT),
  digest         text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
  key_id         text NOT NULL,
  signature      bytea NOT NULL CHECK (length(signature) = 64),
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'quarantined')),
  status_reason  text,
  registered_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, environment_id, name),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  CHECK (access_mode = 'write' OR NOT destructive)
);

CREATE TABLE surya.prompt_registry (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  agent          text NOT NULL CHECK (agent ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  commit_sha     text NOT NULL CHECK (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  prompt_text    text NOT NULL,
  prompt_sha256  text NOT NULL CHECK (prompt_sha256 ~ '^[0-9a-f]{64}$'),
  key_id         text NOT NULL,
  signature      bytea NOT NULL CHECK (length(signature) = 64),
  registered_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, environment_id, agent, commit_sha),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);

CREATE TABLE surya.hitl_approvals (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  server         text NOT NULL,
  tool           text NOT NULL,
  args_sha256    text NOT NULL CHECK (args_sha256 ~ '^[0-9a-f]{64}$'),
  requested_by   text NOT NULL,
  run_id         text CHECK (run_id ~ '^[A-Za-z0-9._:-]{1,128}$'), -- agent run to signal on decision
  status         text NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'rejected', 'consumed', 'expired')),
  decided_by     text,
  decided_acr    text,
  reason         text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  decided_at     timestamptz,
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  CHECK (status IN ('pending', 'expired') OR decided_by IS NOT NULL),
  CHECK (decided_by IS NULL OR decided_by <> requested_by)
);
CREATE INDEX hitl_approvals_pending ON surya.hitl_approvals (tenant_id, environment_id, created_at)
  WHERE status = 'pending';

CREATE TABLE surya.a2a_tasks (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  context_id     uuid NOT NULL DEFAULT gen_random_uuid(),
  agent          text NOT NULL,
  requested_by   text NOT NULL,
  state          text NOT NULL CHECK (state IN ('TASK_STATE_SUBMITTED', 'TASK_STATE_WORKING',
                   'TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', 'TASK_STATE_CANCELED',
                   'TASK_STATE_REJECTED', 'TASK_STATE_INPUT_REQUIRED', 'TASK_STATE_AUTH_REQUIRED')),
  answer         text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tool_registry', 'prompt_registry', 'hitl_approvals', 'a2a_tasks'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_env_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
      WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())', t);
  END LOOP;
END
$$;

GRANT SELECT, INSERT ON surya.tool_registry, surya.prompt_registry TO surya_app;
-- Re-registration replaces the signed columns; integrity rests on signature verification at
-- every read, not on column grants. tenant_id, environment_id and name are never updatable.
GRANT UPDATE (server_url, access_mode, destructive, requires_hitl, schema_sha256, manifest, digest,
  key_id, signature, status, status_reason, registered_at) ON surya.tool_registry TO surya_app;
GRANT SELECT, INSERT ON surya.hitl_approvals, surya.a2a_tasks TO surya_app;
GRANT UPDATE (status, decided_by, decided_acr, reason, decided_at) ON surya.hitl_approvals TO surya_app;
GRANT UPDATE (state, answer, updated_at) ON surya.a2a_tasks TO surya_app;
