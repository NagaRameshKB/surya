// Package audit appends to and verifies the per-tenant SHA-256 hash-chained audit ledger.
// The database trigger computes each link under a per-tenant advisory lock; this package
// recomputes the identical preimage to verify a chain independently (online or from an
// offline JSONL export). Audit-before-act: callers append before the governed action and
// abort it if the append fails.
package audit
