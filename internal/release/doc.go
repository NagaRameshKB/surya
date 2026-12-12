// Package release is the GitHub-to-environment release pipeline (M5-design §2): repository
// bindings, HMAC-verified push webhooks, bundle uploads authenticated by the GitHub Actions
// OIDC token of the exact commit, immutable release-signed bundles, digest-pinned deploys,
// gated promotions and one-call rollback. Every governed change is audited before it happens
// and runs in one RLS-scoped transaction.
package release
