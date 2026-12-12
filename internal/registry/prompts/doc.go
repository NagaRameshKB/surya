// Package prompts is the immutable, signed system-prompt registry keyed by (agent,
// commit_sha). Every load re-hashes the text and re-verifies the Ed25519 signature, and the
// hash must match the deployment record; any mismatch aborts the load (invariant 4). (M3)
package prompts
