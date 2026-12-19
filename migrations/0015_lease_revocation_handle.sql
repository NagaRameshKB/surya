-- Early revocation from any replica (issue #42, docs/design/horizontal-scale.md, section 6).
-- A backend that revokes by token (RFC 7009) needs the token to revoke it, and the replica
-- that revokes is often not the one that issued it. The broker stores the backend's handle
-- here, sealed with AES-256-GCM under a key derived from the KEK and bound to the lease's
-- tenant, environment, id and backend; plaintext never reaches the database. It is cleared
-- when the backend confirms the revocation.
SET LOCAL ROLE surya_owner;

ALTER TABLE surya.secret_leases ADD COLUMN revocation_handle bytea
  CHECK (revocation_handle IS NULL OR octet_length(revocation_handle) BETWEEN 29 AND 65600);
GRANT UPDATE (revocation_handle) ON surya.secret_leases TO surya_app;
