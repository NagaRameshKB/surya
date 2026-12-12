-- M2: per-environment data keys and the encrypted, partitioned LLM response/plan caches.
-- pgvector is created by the administrative migration connection (extension DDL needs it).
CREATE EXTENSION IF NOT EXISTS vector;

SET LOCAL ROLE surya_owner;

-- One wrapped data-encryption key per (tenant, environment). Deleting the row is
-- crypto-erasure: every cache entry sealed under it becomes permanently unreadable.
CREATE TABLE surya.tenant_data_keys (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  key_id         uuid NOT NULL DEFAULT gen_random_uuid(),
  kek_id         text NOT NULL CHECK (kek_id ~ '^[a-z0-9:_-]{1,64}$'),
  wrapped_dek    bytea NOT NULL CHECK (length(wrapped_dek) = 60), -- nonce 12 + key 32 + tag 16
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, environment_id),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id)
);
ALTER TABLE surya.tenant_data_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.tenant_data_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.tenant_data_keys
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());

-- Response cache. partition = HMAC(tenant, env, role_scope, commit_sha, policy_version);
-- entry_key = HMAC(partition, canonical request). Payloads are AES-256-GCM sealed under the
-- environment's DEK with AAD = partition || entry_key.
CREATE TABLE surya.llm_cache (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  entry_key      bytea NOT NULL CHECK (length(entry_key) = 32),
  partition      bytea NOT NULL CHECK (length(partition) = 32),
  model_alias    text NOT NULL,
  context_digest bytea NOT NULL CHECK (length(context_digest) = 32),
  embedding      vector(384),
  key_id         uuid NOT NULL,
  nonce          bytea NOT NULL CHECK (length(nonce) = 12),
  ciphertext     bytea NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, environment_id, entry_key),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '7 days')
);
CREATE INDEX llm_cache_semantic_scope ON surya.llm_cache (partition, model_alias, context_digest);
CREATE INDEX llm_cache_embedding ON surya.llm_cache USING hnsw (embedding vector_cosine_ops);
ALTER TABLE surya.llm_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.llm_cache FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.llm_cache
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());

-- Deterministic action-plan cache: read-only plans only (enforced in internal/llmgw/cache).
CREATE TABLE surya.llm_plan_cache (
  tenant_id      uuid NOT NULL,
  environment_id uuid NOT NULL,
  plan_key       bytea NOT NULL CHECK (length(plan_key) = 32),
  key_id         uuid NOT NULL,
  nonce          bytea NOT NULL CHECK (length(nonce) = 12),
  ciphertext     bytea NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, environment_id, plan_key),
  FOREIGN KEY (tenant_id, environment_id) REFERENCES surya.environments (tenant_id, id),
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '7 days')
);
ALTER TABLE surya.llm_plan_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE surya.llm_plan_cache FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_env_isolation ON surya.llm_plan_cache
  USING (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment())
  WITH CHECK (tenant_id = surya.current_tenant() AND environment_id = surya.current_environment());

GRANT SELECT, INSERT, DELETE ON surya.tenant_data_keys TO surya_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON surya.llm_cache, surya.llm_plan_cache TO surya_app;
