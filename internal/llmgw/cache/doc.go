// Package cache — semantic response cache and deterministic action-plan cache, partitioned by
// tenant+env+role_scope+commit_sha+policy_version. Write side effects are never cached. (M2)
package cache
