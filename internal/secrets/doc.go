// Package secrets is the Dynamic Secret Broker. It issues short-lived (60–300 s) leases scoped
// to (tenant, environment, task, tool, target) from per-environment backends, records lease
// metadata (never the credential) under RLS, audits before acting, and revokes by lease, task
// or expiry. A principal can only reach backends registered for its own environment, so a
// `testing` principal can never obtain a `prod` credential.
package secrets
