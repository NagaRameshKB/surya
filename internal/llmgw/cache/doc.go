// Package cache is the semantic response cache and deterministic action-plan cache, partitioned
// by HMAC(tenant, env, role_scope, commit_sha, policy_version) and sealed under a per-
// environment data key (crypto-erasure). Write side effects are never cached. (M2)
package cache
