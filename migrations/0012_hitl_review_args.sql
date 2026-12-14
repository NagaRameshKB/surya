-- HITL review: a reviewer must see the exact arguments they approve, not a redacted preview
-- in which two different recipients or accounts look the same. The canonical arguments are
-- kept, bounded like the preview; a gated call too large to show is refused, never hidden.
-- Only principals allowed hitl.decide are served this column (internal/orchestrator/hitl);
-- everyone else still sees args_preview. Rows written before this migration have no args and
-- fall back to the preview.
SET LOCAL ROLE surya_owner;

ALTER TABLE surya.hitl_approvals ADD COLUMN args text
  CHECK (args IS NULL OR (args IS JSON OBJECT AND length(args) <= 8192));
