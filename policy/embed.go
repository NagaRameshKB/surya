// Package policy embeds the Rego policies that services evaluate in-process.
package policy

import _ "embed"

// AuthzRego is the RBAC + ABAC policy evaluated by internal/authz.
//
//go:embed rego/surya/authz/authz.rego
var AuthzRego string
