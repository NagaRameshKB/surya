-- Agent registration, phase 5 (docs/design/agent-registration.md, section 8): what an external
-- agent's run did so far, for the sentinel. SURYA's own runs keep this in their workflow.
SET LOCAL ROLE surya_owner;

CREATE TABLE surya.agent_run_flows (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  run_id         text NOT NULL,
  sealed         bytea NOT NULL CHECK (length(sealed) <= 400000), -- AES-256-GCM, bound to the run
  score          numeric(4, 3) NOT NULL DEFAULT 0 CHECK (score BETWEEN 0 AND 1),
  marks          text[] NOT NULL DEFAULT '{}' CHECK (cardinality(marks) <= 16), -- detectors that fired on model answers (surya-gw)
  updated_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, environment_id, run_id),
  FOREIGN KEY (tenant_id, environment_id, run_id) REFERENCES surya.agent_runs (tenant_id, environment_id, id)
);
ALTER TABLE surya.agent_run_flows ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.agent_run_flows FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.agent_run_flows
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());
GRANT SELECT, INSERT, DELETE ON surya.agent_run_flows TO surya_app;
GRANT UPDATE (sealed, score, marks, updated_at) ON surya.agent_run_flows TO surya_app;
