// Package tenancy carries the verified request scope {tenant, environment, subject, roles,
// trust} through context.Context and opens database transactions bound to that scope.
// A call without a principal fails closed. See docs/milestones/M1-design.md.
package tenancy
