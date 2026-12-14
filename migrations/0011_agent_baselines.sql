-- Behaviour baselines (docs/design/behaviour-baselines.md): each agent's learned normal
-- behaviour per tenant and environment. Profiles hold argument shapes (key names and value
-- types), never argument values. Only the sentinel guard activity writes them; they can only
-- add signal to the sentinel score.
SET LOCAL ROLE surya_owner;

CREATE TABLE surya.agent_baselines (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  agent          text NOT NULL CHECK (length(agent) BETWEEN 1 AND 128),
  runs           integer NOT NULL DEFAULT 0 CHECK (runs >= 0),
  profile        text NOT NULL DEFAULT '{"v":1}' CHECK (profile IS JSON OBJECT AND length(profile) <= 262144),
  updated_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, environment_id, agent),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);

-- One row per run learned, so a retried guard activity never counts a run twice.
CREATE TABLE surya.agent_baseline_runs (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  agent          text NOT NULL,
  run_id         text NOT NULL CHECK (run_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
  learned_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, environment_id, agent, run_id),
  FOREIGN KEY (tenant_id, environment_id, agent) REFERENCES surya.agent_baselines (tenant_id, environment_id, agent)
);
CREATE INDEX agent_baseline_runs_age ON surya.agent_baseline_runs (learned_at);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agent_baselines', 'agent_baseline_runs'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_env_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
      WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())', t);
  END LOOP;
END
$$;

GRANT SELECT, INSERT ON surya.agent_baselines, surya.agent_baseline_runs TO surya_app;
GRANT UPDATE (runs, profile, updated_at) ON surya.agent_baselines TO surya_app;
