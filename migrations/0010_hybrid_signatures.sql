-- Issues 9 and 10: signatures are algorithm-agile. A stored signature is either Ed25519
-- (64 bytes) or hybrid Ed25519 || ML-DSA-65 (64 + 3309 = 3373 bytes); the trusted key named by
-- key_id decides which, and every row was verified before insert (docs/design/hybrid-signatures.md).
SET LOCAL ROLE surya_owner;

ALTER TABLE surya.tool_registry
  DROP CONSTRAINT tool_registry_signature_check,
  ADD CONSTRAINT tool_registry_signature_check CHECK (length(signature) IN (64, 3373));

ALTER TABLE surya.prompt_registry
  DROP CONSTRAINT prompt_registry_signature_check,
  ADD CONSTRAINT prompt_registry_signature_check CHECK (length(signature) IN (64, 3373));

ALTER TABLE surya.release_bundles
  DROP CONSTRAINT release_bundles_signature_check,
  ADD CONSTRAINT release_bundles_signature_check CHECK (length(signature) IN (64, 3373));
