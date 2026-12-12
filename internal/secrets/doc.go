// Package secrets — Dynamic Secret Broker: task-scoped leases (60-300 s), backends (Postgres roles, RFC 8693 token exchange, SPIFFE SVIDs), revocation on kill. Never persists plaintext. (M1)
//
// Boundary: see docs/milestones/M0-design.md section 1. Implementation is gated on milestone approval.
package secrets
