# METADATA
# title: Permissive license gate (Rule 4)
# description: >-
#   Deny-by-default SPDX expression check. Input is the normalised inventory
#   produced by scripts/license-audit.sh: {"components": [{name, version, license, scope}]}.
package surya.supplychain.license

import rego.v1

allowed contains lower(l) if some l in data.surya.license.allowlist

exceptions contains lower(trim_space(e)) if some e in data.surya.license.exceptions

# Content hashes ("sha256:<hex>") that SBOM tools report for files they could not classify,
# which a reviewer confirmed are attribution NOTICEs or misdetected source, not licenses.
# A changed file has a new hash and is denied again until reviewed.
reviewed_term(t) if {
	startswith(t, "sha256:")
	object.get(data.surya.license, ["reviewed_non_license_files", substring(t, 7, -1)], null) != null
}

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

# Python client packages (sdk/python, scope "pypi-client", docs/design/client-adapters.md) may also
# use client_packages.allowlist, or a reviewed exception for that package name with exactly that
# license. Shipped images and every other scope keep the plain allowlist.
client_allowed contains lower(l) if some l in object.get(data.surya.license, ["client_packages", "allowlist"], [])

client_exceptions := object.get(data.surya.license, ["client_packages", "exceptions"], {})

component_ok(c) if expression_ok(c.license, allowed)

component_ok(c) if {
	c.scope == "pypi-client"
	expression_ok(c.license, allowed | client_allowed)
}

component_ok(c) if {
	c.scope == "pypi-client"
	trim_space(c.license) == client_exceptions[c.name].license
}

expression_ok(expr, _) if lower(trim_space(expr)) in exceptions

expression_ok(expr, ok) if {
	e := unwrap(trim_space(expr))
	not contains(e, "(")
	not regex.match(`(?i)\sWITH\s`, e)
	some alt in regex.split(`(?i)\s+OR\s+`, e)
	terms := [x |
		some raw in regex.split(`(?i)\s+AND\s+`, trim_space(alt))
		x := trim_space(raw)
		not reviewed_term(x)
	]
	count(terms) > 0
	every t in terms {
		lower(t) in ok
	}
}

# Strip one pair of wrapping parentheses, e.g. "(MIT OR Apache-2.0)".
# Nested or partial parentheses are left in place and therefore denied.
unwrap(e) := substring(e, 1, count(e) - 2) if {
	startswith(e, "(")
	endswith(e, ")")
	strings.count(e, "(") == 1
} else := e
