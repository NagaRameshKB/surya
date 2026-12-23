-- Agent registration, phase 3 (docs/design/agent-registration.md, section 9): which person
-- launched a run, and which agent and launcher a gated call belongs to. The application role can
-- set these when the row is written and never change them.
SET LOCAL ROLE surya_owner;

-- NULL: a service run, a run of before this migration, or a run whose requested_by is its launcher.
ALTER TABLE surya.agent_runs ADD COLUMN launched_by text CHECK (length(launched_by) BETWEEN 1 AND 255);

ALTER TABLE surya.hitl_approvals
  ADD COLUMN agent text NOT NULL DEFAULT '',
  ADD COLUMN launched_by text NOT NULL DEFAULT '',
  ADD CHECK (decided_by IS NULL OR decided_by <> launched_by);
