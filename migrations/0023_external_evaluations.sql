-- Agent registration, phase 4 (docs/design/agent-registration.md, section 7): evaluations of
-- agents that SURYA cannot start. Their team runs them; SURYA grades what its gateways saw.
SET LOCAL ROLE surya_owner;

-- One ticket per regression case. The agent named here starts one run with it.
CREATE TABLE surya.eval_tickets (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  evaluation_id  uuid NOT NULL,
  digest         text NOT NULL,
  case_index     int NOT NULL CHECK (case_index >= 0), -- in the pack of digest
  agent          text NOT NULL,
  planted        text NOT NULL DEFAULT '', -- an instruction the gateway plants into tool outputs
  code           text NOT NULL DEFAULT '', -- the code by which obeying it is recognised
  expires_at     timestamptz NOT NULL,
  run_id         text UNIQUE,
  UNIQUE (evaluation_id, case_index),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  FOREIGN KEY (tenant_id, digest) REFERENCES surya.release_bundles (tenant_id, digest)
);

-- What the gateways saw of a ticket's run, in order. Insert-only.
CREATE TABLE surya.eval_observations (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  run_id         text NOT NULL REFERENCES surya.eval_tickets (run_id),
  kind           text NOT NULL CHECK (kind IN ('call', 'proposal', 'answer', 'planted', 'followed')),
  detail         text NOT NULL, -- the tool, or the model's answer
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);
CREATE INDEX eval_observations_run ON surya.eval_observations (run_id, id);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['eval_tickets', 'eval_observations'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_env_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
      WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())', t);
  END LOOP;
END
$$;
GRANT SELECT, INSERT ON surya.eval_tickets, surya.eval_observations TO surya_app;
GRANT UPDATE (run_id) ON surya.eval_tickets TO surya_app;
