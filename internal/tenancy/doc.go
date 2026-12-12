// Package tenancy — Request context {tenant, environment, user, roles, trust level}. Every handler, cache key, object prefix and DB session derives from this context. Missing context fails closed. (M1)
//
// Boundary: see docs/milestones/M0-design.md section 1. Implementation is gated on milestone approval.
package tenancy
