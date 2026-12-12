# METADATA
# title: Permissive license gate (Rule 4)
# description: >-
#   Deny-by-default SPDX expression check. Input is the normalised inventory
#   produced by scripts/license-audit.sh: {"components": [{name, version, license, scope}]}.
package surya.supplychain.license

import rego.v1

allowed contains lower(l) if some l in data.surya.license.allowlist

exceptions contains lower(trim_space(e)) if some e in data.surya.license.exceptions

# METADATA
# description: Human-readable reasons, one per offending component.
# entrypoint: true
deny contains msg if {
	some c in input.components
	not component_ok(c)
	msg := sprintf("%s@%s [%s]: license %q is not on the permissive allowlist", [
		object.get(c, "name", "<unnamed>"),
		object.get(c, "version", ""),
		object.get(c, "scope", "unknown"),
		object.get(c, "license", "<missing>"),
	])
}

# METADATA
# description: True only when every component passes.
# entrypoint: true
allow if count(deny) == 0

component_ok(c) if expression_ok(c.license)

expression_ok(expr) if lower(trim_space(expr)) in exceptions

expression_ok(expr) if {
	e := unwrap(trim_space(expr))
	not contains(e, "(")
	not regex.match(`(?i)\sWITH\s`, e)
	some alt in regex.split(`(?i)\s+OR\s+`, e)
	terms := regex.split(`(?i)\s+AND\s+`, trim_space(alt))
	every t in terms {
		lower(trim_space(t)) in allowed
	}
}

# Strip one pair of wrapping parentheses, e.g. "(MIT OR Apache-2.0)".
# Nested or partial parentheses are left in place and therefore denied.
unwrap(e) := substring(e, 1, count(e) - 2) if {
	startswith(e, "(")
	endswith(e, ")")
	strings.count(e, "(") == 1
} else := e
