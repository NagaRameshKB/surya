-- A security review of a promotion covers the agents that waited for one when it was given
-- (docs/design/agent-registration.md, section 6). If another agent's review runs out before the
-- promotion is carried out, that agent needs a review of its own, so a promotion can have several.
-- Approvals from before this migration name no agent: a promotion still pending is reviewed again.
SET LOCAL ROLE surya_owner;

ALTER TABLE surya.promotion_reviews
  DROP CONSTRAINT promotion_reviews_pkey,
  ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  ADD COLUMN agents text[] NOT NULL DEFAULT '{}';
CREATE UNIQUE INDEX promotion_reviews_rejected ON surya.promotion_reviews (promotion_id) WHERE decision = 'rejected';
CREATE INDEX promotion_reviews_promotion ON surya.promotion_reviews (promotion_id, decided_at);
