-- Agent registration, phase 4 (docs/design/agent-registration.md, section 6): the security review
-- of a production promotion, its rejection, and which reviewed state each released agent has.
SET LOCAL ROLE surya_owner;

ALTER TABLE surya.promotions DROP CONSTRAINT promotions_status_check;
ALTER TABLE surya.promotions
  ADD CONSTRAINT promotions_status_check CHECK (status IN ('pending', 'executed', 'expired', 'rejected')),
  -- The agents that waited for a review when the promotion was last looked at; shown to people.
  -- The decision is worked out again whenever the promotion could be carried out.
  ADD COLUMN review_agents text[] NOT NULL DEFAULT '{}';

-- What a security reviewer, or for a rejection also a release approver, decided. Insert-only.
CREATE TABLE surya.promotion_reviews (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  promotion_id   uuid NOT NULL REFERENCES surya.promotions (id),
  decision       text NOT NULL CHECK (decision IN ('approved', 'rejected')),
  reviewer       text NOT NULL,
  reviewer_acr   text NOT NULL,
  requested_by   text NOT NULL,
  reason         text NOT NULL DEFAULT '' CHECK (length(reason) <= 1000),
  decided_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (promotion_id, decision),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  CHECK (reviewer <> requested_by),
  CHECK (decision = 'approved' OR length(trim(reason)) > 0)
);

-- The review behind an agent as released in one bundle. 'carried': the release changed nothing
-- that takes a review, so it keeps the reviewer and the date of the one before. The release key
-- signs each row. Insert-only.
CREATE TABLE surya.agent_reviews (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             uuid NOT NULL PRIMARY KEY,
  agent          text NOT NULL CHECK (agent ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  bundle_digest  text NOT NULL CHECK (bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
  outcome        text NOT NULL CHECK (outcome IN ('approved', 'carried')),
  reviewer       text NOT NULL,
  reviewed_at    timestamptz NOT NULL,
  key_id         text NOT NULL,
  signature      bytea NOT NULL CHECK (length(signature) IN (64, 3373)),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);
CREATE INDEX agent_reviews_latest ON surya.agent_reviews (tenant_id, environment_id, agent, bundle_digest, reviewed_at DESC);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['promotion_reviews', 'agent_reviews'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_env_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
      WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())', t);
  END LOOP;
END
$$;
GRANT SELECT, INSERT ON surya.promotion_reviews, surya.agent_reviews TO surya_app;
GRANT UPDATE (review_agents) ON surya.promotions TO surya_app;
