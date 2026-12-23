-- Agent registration, phase 2 (docs/design/agent-registration.md, section 5, rules 3 and 6):
-- each agent's own month budget, and the tool calls of a run.
SET LOCAL ROLE surya_owner;

-- What an agent spent in a month. The limit is not here: it comes from the agent's signed record.
CREATE TABLE surya.agent_budgets (
  tenant_id          uuid NOT NULL,
  environment_id     uuid NOT NULL,
  agent              text NOT NULL,
  period_start       date NOT NULL CHECK (period_start = date_trunc('month', period_start)::date),
  spent_micro_usd    bigint NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
  reserved_micro_usd bigint NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
  PRIMARY KEY (tenant_id, environment_id, agent, period_start),
  FOREIGN KEY (tenant_id, environment_id, agent) REFERENCES surya.agent_registry (tenant_id, environment_id, name)
);

-- A tenant admin's lower limit for one environment. It can only tighten the reviewed one: the
-- gateways use the smaller of the two.
CREATE TABLE surya.agent_budget_limits (
  tenant_id       uuid NOT NULL,
  environment_id  uuid NOT NULL,
  agent           text NOT NULL,
  limit_micro_usd bigint NOT NULL CHECK (limit_micro_usd >= 0),
  set_by          text NOT NULL,
  set_at          timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, environment_id, agent),
  FOREIGN KEY (tenant_id, environment_id, agent) REFERENCES surya.agent_registry (tenant_id, environment_id, name)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agent_budgets', 'agent_budget_limits'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_env_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
      WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())', t);
  END LOOP;
END
$$;

-- The agent a reservation also counts against. NULL: a caller not held to a record.
ALTER TABLE surya.llm_reservations ADD COLUMN agent text;

ALTER TABLE surya.agent_runs ADD COLUMN tool_calls integer NOT NULL DEFAULT 0 CHECK (tool_calls >= 0);

GRANT SELECT, INSERT ON surya.agent_budgets TO surya_app;
GRANT UPDATE (spent_micro_usd, reserved_micro_usd) ON surya.agent_budgets TO surya_app;
GRANT SELECT, INSERT, DELETE ON surya.agent_budget_limits TO surya_app;
GRANT UPDATE (limit_micro_usd, set_by, set_at) ON surya.agent_budget_limits TO surya_app;
GRANT UPDATE (tool_calls) ON surya.agent_runs TO surya_app;
