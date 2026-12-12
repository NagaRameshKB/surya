-- M5: org-defined environment configuration, GitHub sync, signed bundles, promotion, evals.
SET LOCAL ROLE surya_owner;

ALTER TABLE surya.environments
  ADD COLUMN policy_profile text NOT NULL DEFAULT 'default' CHECK (policy_profile ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
  ADD COLUMN secret_backend text NOT NULL DEFAULT 'default' CHECK (secret_backend ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
  ADD COLUMN endpoints text[] NOT NULL DEFAULT '{}' CHECK (cardinality(endpoints) <= 64),
  ADD COLUMN monthly_budget_micro_usd bigint NOT NULL DEFAULT 0 CHECK (monthly_budget_micro_usd >= 0),
  ADD COLUMN per_run_budget_micro_usd bigint NOT NULL DEFAULT 0 CHECK (per_run_budget_micro_usd >= 0),
  ADD COLUMN promote_from uuid,
  ADD COLUMN eval_required boolean NOT NULL DEFAULT false,
  ADD COLUMN approvals_required int NOT NULL DEFAULT 0 CHECK (approvals_required BETWEEN 0 AND 5),
  ADD COLUMN redteam_min_detection numeric(4, 3) NOT NULL DEFAULT 1.0
    CHECK (redteam_min_detection BETWEEN 0 AND 1),
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(),
  ADD FOREIGN KEY (tenant_id, promote_from) REFERENCES surya.environments (tenant_id, id),
  ADD CHECK (promote_from IS NULL OR promote_from <> id),
  -- A prod environment receives releases only along its promotion edge, and that edge is gated.
  -- (A prod environment without an edge can receive nothing: direct deploys to prod are denied.)
  ADD CHECK (kind <> 'prod' OR promote_from IS NULL OR (eval_required AND approvals_required >= 1));

-- Repository bindings: which repo, branch and release workflow may publish for this tenant,
-- and which entry environment receives new bundles. The webhook secret is referenced by the
-- name of the env var holding it; the value is never stored.
CREATE TABLE surya.github_bindings (
  tenant_id          uuid NOT NULL REFERENCES surya.tenants (id),
  id                 uuid NOT NULL DEFAULT gen_random_uuid(),
  repository_id      bigint NOT NULL CHECK (repository_id > 0),
  repository         text NOT NULL CHECK (repository ~ '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$'),
  branch             text NOT NULL CHECK (branch ~ '^[A-Za-z0-9._/-]{1,200}$' AND branch !~ '\.\.'),
  workflow           text NOT NULL CHECK (workflow ~ '^\.github/workflows/[A-Za-z0-9_.-]{1,100}\.ya?ml$'),
  pack_path          text NOT NULL DEFAULT '.' CHECK (pack_path ~ '^[A-Za-z0-9_./-]{1,200}$' AND pack_path !~ '\.\.'),
  webhook_secret_env text NOT NULL CHECK (webhook_secret_env ~ '^SURYA_[A-Z0-9_]{1,64}$'),
  deploy_env         uuid NOT NULL,
  created_by         text NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, repository_id, branch),
  FOREIGN KEY (tenant_id, deploy_env) REFERENCES surya.environments (tenant_id, id)
);

-- Webhook deliveries already processed (replay protection). Insert-only.
CREATE TABLE surya.github_deliveries (
  tenant_id   uuid NOT NULL REFERENCES surya.tenants (id),
  delivery_id uuid NOT NULL,
  binding_id  uuid NOT NULL,
  event       text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, delivery_id),
  FOREIGN KEY (tenant_id, binding_id) REFERENCES surya.github_bindings (tenant_id, id)
);

-- Commits GitHub reported as pushed to a bound branch (HMAC-verified). Insert-only.
CREATE TABLE surya.github_pushes (
  tenant_id   uuid NOT NULL REFERENCES surya.tenants (id),
  binding_id  uuid NOT NULL,
  commit_sha  text NOT NULL CHECK (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  delivery_id uuid NOT NULL,
  pushed_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, binding_id, commit_sha),
  FOREIGN KEY (tenant_id, binding_id) REFERENCES surya.github_bindings (tenant_id, id)
);

-- One immutable, release-signed bundle per (binding, commit). Insert-only.
CREATE TABLE surya.release_bundles (
  tenant_id    uuid NOT NULL REFERENCES surya.tenants (id),
  digest       text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
  binding_id   uuid NOT NULL,
  commit_sha   text NOT NULL CHECK (commit_sha ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  pack_name    text NOT NULL,
  pack_version text NOT NULL,
  content      bytea NOT NULL CHECK (length(content) <= 8388608),
  key_id       text NOT NULL,
  signature    bytea NOT NULL CHECK (length(signature) = 64),
  submitted_by text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, digest),
  UNIQUE (tenant_id, binding_id, commit_sha),
  FOREIGN KEY (tenant_id, binding_id) REFERENCES surya.github_bindings (tenant_id, id)
);

-- Every release into an environment (deploy, promote, rollback). Insert-only.
CREATE TABLE surya.release_history (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  digest         text NOT NULL,
  commit_sha     text NOT NULL,
  action         text NOT NULL CHECK (action IN ('deploy', 'promote', 'rollback')),
  promotion_id   uuid,
  actor          text NOT NULL,
  released_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  FOREIGN KEY (tenant_id, digest) REFERENCES surya.release_bundles (tenant_id, digest)
);
CREATE INDEX release_history_current ON surya.release_history (tenant_id, environment_id, released_at DESC);

CREATE TABLE surya.promotions (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL, -- target
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  source_env     uuid NOT NULL,
  digest         text NOT NULL,
  eval_run_id    uuid,
  requested_by   text NOT NULL,
  status         text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'executed', 'expired')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  executed_at    timestamptz,
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  FOREIGN KEY (tenant_id, source_env) REFERENCES surya.environments (tenant_id, id),
  FOREIGN KEY (tenant_id, digest) REFERENCES surya.release_bundles (tenant_id, digest),
  CHECK ((status = 'executed') = (executed_at IS NOT NULL))
);

CREATE TABLE surya.promotion_approvals (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  promotion_id   uuid NOT NULL REFERENCES surya.promotions (id),
  approver       text NOT NULL,
  approver_acr   text NOT NULL,
  requested_by   text NOT NULL,
  approved_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (promotion_id, approver),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  CHECK (approver <> requested_by)
);

CREATE TABLE surya.eval_runs (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  id             uuid PRIMARY KEY,
  digest         text NOT NULL,
  passed         boolean NOT NULL,
  cases_passed   int NOT NULL CHECK (cases_passed >= 0),
  cases_total    int NOT NULL CHECK (cases_total >= cases_passed),
  redteam_caught int NOT NULL CHECK (redteam_caught >= 0),
  redteam_total  int NOT NULL CHECK (redteam_total >= redteam_caught),
  benign_flagged int NOT NULL CHECK (benign_flagged >= 0),
  results        text NOT NULL CHECK (results IS JSON ARRAY),
  requested_by   text NOT NULL,
  finished_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  FOREIGN KEY (tenant_id, digest) REFERENCES surya.release_bundles (tenant_id, digest)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['github_bindings', 'github_deliveries', 'github_pushes', 'release_bundles'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant()) WITH CHECK (tenant_id = surya.current_tenant())', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['release_history', 'promotions', 'promotion_approvals', 'eval_runs'] LOOP
    EXECUTE format('ALTER TABLE surya.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_env_isolation ON surya.%I
      USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
      WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())', t);
  END LOOP;
END
$$;

-- Environments are tenant-level configuration: kind, name and tenant never change.
GRANT INSERT ON surya.environments TO surya_app;
GRANT UPDATE (policy_profile, secret_backend, endpoints, monthly_budget_micro_usd, per_run_budget_micro_usd,
  promote_from, eval_required, approvals_required, redteam_min_detection, requires_approval_for_write,
  updated_at) ON surya.environments TO surya_app;
GRANT SELECT, INSERT ON surya.github_bindings, surya.github_deliveries, surya.github_pushes,
  surya.release_bundles, surya.release_history, surya.promotions, surya.promotion_approvals,
  surya.eval_runs TO surya_app;
GRANT UPDATE (status, executed_at) ON surya.promotions TO surya_app;
