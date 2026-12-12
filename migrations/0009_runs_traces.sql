-- M6: run read model for the console and decision-level traces (Rule 17).
SET LOCAL ROLE surya_owner;

-- One row per agent run, written by orchestrator activities. Temporal remains the source of
-- truth for execution; this is what the console lists and the governor/FinOps views read.
CREATE TABLE surya.agent_runs (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             text NOT NULL CHECK (id ~ '^[A-Za-z0-9._:-]{1,128}$'),
  agent          text NOT NULL CHECK (length(agent) BETWEEN 1 AND 128),
  requested_by   text NOT NULL,
  state          text NOT NULL,
  step           text NOT NULL DEFAULT '',
  plan           text NOT NULL DEFAULT '[]' CHECK (plan IS JSON ARRAY),
  proposed       text NOT NULL DEFAULT '[]' CHECK (proposed IS JSON ARRAY),
  sentinel_score numeric(4, 3) NOT NULL DEFAULT 0 CHECK (sentinel_score BETWEEN 0 AND 1),
  detail         text NOT NULL DEFAULT '',
  started_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  finished_at    timestamptz,
  PRIMARY KEY (tenant_id, environment_id, id),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);
CREATE INDEX agent_runs_recent ON surya.agent_runs (tenant_id, environment_id, updated_at DESC);

-- Decision-level runtime chain-of-thought, already PII-redacted. Insert-only.
CREATE TABLE surya.trace_events (
  tenant_id          uuid NOT NULL,
  environment_id     uuid NOT NULL,
  id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  trace_id           text NOT NULL CHECK (trace_id ~ '^[0-9a-f]{32}$'),
  span_id            text NOT NULL CHECK (span_id ~ '^[0-9a-f]{16}$'),
  run_id             text NOT NULL,
  agent              text NOT NULL,
  kind               text NOT NULL CHECK (kind IN ('plan', 'guard', 'tool', 'answer', 'state')),
  reasoning_summary  text NOT NULL DEFAULT '' CHECK (length(reasoning_summary) <= 4000),
  considered_options text NOT NULL DEFAULT '[]' CHECK (considered_options IS JSON ARRAY),
  selected_action    text NOT NULL DEFAULT '' CHECK (length(selected_action) <= 1000),
  confidence         numeric(4, 3) NOT NULL DEFAULT 0 CHECK (confidence BETWEEN 0 AND 1),
  policy_checks      text NOT NULL DEFAULT '[]' CHECK (policy_checks IS JSON ARRAY),
  input_trust        text NOT NULL DEFAULT '',
  occurred_at        timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);
CREATE INDEX trace_events_run ON surya.trace_events (tenant_id, environment_id, run_id, id);
CREATE INDEX trace_events_age ON surya.trace_events (occurred_at);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agent_runs', 'trace_events'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_env_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
      WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())', t);
  END LOOP;
END
$$;

GRANT SELECT, INSERT ON surya.agent_runs, surya.trace_events TO surya_app;
GRANT UPDATE (state, step, plan, proposed, sentinel_score, detail, updated_at, finished_at)
  ON surya.agent_runs TO surya_app;

-- Rule 26: per-run FinOps cap. A reservation made inside an agent run carries the run id so
-- that the run's total spend can be bounded by environments.per_run_budget_micro_usd.
ALTER TABLE surya.llm_reservations ADD COLUMN run_id text CHECK (run_id IS NULL OR length(run_id) <= 128);
CREATE INDEX llm_reservations_run ON surya.llm_reservations (tenant_id, environment_id, run_id, period_start)
  WHERE run_id IS NOT NULL;

-- Rule 19 HITL inbox: the reviewer sees the redacted arguments they approve, not only their
-- digest. The digest stays the binding (consume matches args_sha256); this is display only.
ALTER TABLE surya.hitl_approvals ADD COLUMN args_preview text NOT NULL DEFAULT '{}'
  CHECK (args_preview IS JSON OBJECT AND length(args_preview) <= 8192);
