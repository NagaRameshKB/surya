-- Client runs (OSS-03, docs/design/client-adapters.md, G1). An agent outside the orchestrator
-- (LangGraph, the Python SDK) registers a run through surya-agentgw, so run-scoped halts,
-- budgets and approvals reach it. Row-level security is unchanged: the table already has its
-- tenant and environment policy; kind only tells the console and the gateways which runs a
-- client owns. Existing rows are orchestrator workflows.
SET LOCAL ROLE surya_owner;

ALTER TABLE surya.agent_runs ADD COLUMN kind text NOT NULL DEFAULT 'workflow'
  CHECK (kind IN ('workflow', 'client'));
