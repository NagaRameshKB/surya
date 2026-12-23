-- Agent registration, phase 2 (docs/design/agent-registration.md, section 11): the console lists
-- which logins call models and tools without a registered agent, from the audit ledger. This index
-- keeps that query cheap; it changes no row (the ledger stays append-only).
SET LOCAL ROLE surya_owner;

CREATE INDEX audit_records_calls ON surya.audit_records (tenant_id, environment_id, occurred_at)
  WHERE event_type IN ('llm.invoke', 'llm.complete', 'llm.cache_hit', 'tool.call', 'run.register');
