-- M2: FinOps budgets. Reservations are taken atomically before a model call and reconciled
-- with actual usage afterwards; an environment without a budget row is denied (fail closed).
SET LOCAL ROLE surya_owner;

CREATE TABLE surya.llm_budgets (
  tenant_id          uuid NOT NULL,
  environment_id     uuid NOT NULL,
  period_start       date NOT NULL CHECK (period_start = date_trunc('month', period_start)::date),
  limit_micro_usd    bigint NOT NULL CHECK (limit_micro_usd >= 0),
  spent_micro_usd    bigint NOT NULL DEFAULT 0 CHECK (spent_micro_usd >= 0),
  reserved_micro_usd bigint NOT NULL DEFAULT 0 CHECK (reserved_micro_usd >= 0),
  PRIMARY KEY (tenant_id, environment_id, period_start),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);
ALTER TABLE surya.llm_budgets ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.llm_budgets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.llm_budgets
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());

CREATE TABLE surya.llm_reservations (
  tenant_id        uuid NOT NULL,
  environment_id   uuid NOT NULL,
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  period_start     date NOT NULL,
  amount_micro_usd bigint NOT NULL CHECK (amount_micro_usd > 0),
  actual_micro_usd bigint CHECK (actual_micro_usd >= 0),
  created_at       timestamptz NOT NULL DEFAULT now(),
  settled_at       timestamptz,
  FOREIGN KEY (tenant_id, environment_id, period_start)
    REFERENCES surya.llm_budgets (tenant_id, environment_id, period_start),
  CHECK ((settled_at IS NULL) = (actual_micro_usd IS NULL))
);
CREATE INDEX llm_reservations_open ON surya.llm_reservations (tenant_id, environment_id, created_at)
  WHERE settled_at IS NULL;
ALTER TABLE surya.llm_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.llm_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.llm_reservations
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());

GRANT SELECT, INSERT ON surya.llm_budgets TO surya_app;
GRANT UPDATE (spent_micro_usd, reserved_micro_usd, limit_micro_usd) ON surya.llm_budgets TO surya_app;
GRANT SELECT, INSERT ON surya.llm_reservations TO surya_app;
GRANT UPDATE (actual_micro_usd, settled_at) ON surya.llm_reservations TO surya_app;
