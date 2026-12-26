package surya.supplychain.license_test

import rego.v1

import data.surya.supplychain.license

comp(l) := {"components": [{"name": "x", "version": "1", "license": l, "scope": "go"}]}

test_each_allowlisted_license_passes if {
	every l in data.surya.license.allowlist {
		license.allow with input as comp(l)
	}
}

test_case_insensitive if license.allow with input as comp("apache-2.0")

test_or_elects_permissive_alternative if license.allow with input as comp("GPL-2.0-only OR BSD-2-Clause")

test_wrapped_or_passes if license.allow with input as comp("(MIT OR Apache-2.0)")

test_and_of_permissive_passes if license.allow with input as comp("MIT AND BSD-3-Clause")

test_lowercase_operators if license.allow with input as comp("mit and isc")

forbidden := [
	"GPL-3.0-only", "GPL-2.0-or-later", "LGPL-2.1-only", "AGPL-3.0-only",
	"SSPL-1.0", "BUSL-1.1", "MPL-2.0", "Elastic-2.0", "RSALv2", "EPL-2.0",
	"LicenseRef-Proprietary", "NOASSERTION", "", "Apache-2.0+",
]

test_each_forbidden_license_denied if {
	every l in forbidden {
		not license.allow with input as comp(l)
	}
}

test_and_with_copyleft_denied if not license.allow with input as comp("MIT AND GPL-3.0-only")

test_or_of_forbidden_denied if not license.allow with input as comp("AGPL-3.0-only OR SSPL-1.0")

test_with_exception_denied if not license.allow with input as comp("Apache-2.0 WITH LLVM-exception")

test_nested_parentheses_denied if not license.allow with input as comp("(MIT OR (Apache-2.0 AND GPL-3.0-only))")

test_missing_license_field_denied if {
	not license.allow with input as {"components": [{"name": "nolicense"}]}
}

test_deny_message_names_component if {
	redis := {"name": "redis", "version": "8.0", "license": "AGPL-3.0-only", "scope": "service"}
	msgs := license.deny with input as {"components": [redis]}
	msgs == {`redis@8.0 [service]: license "AGPL-3.0-only" is not on the permissive allowlist`}
}

test_listed_exception_passes if {
	license.allow with input as comp("Apache-2.0 WITH LLVM-exception")
		with data.surya.license.exceptions as ["Apache-2.0 WITH LLVM-exception"]
}

test_empty_inventory_allows if license.allow with input as {"components": []}

test_one_bad_component_fails_whole_inventory if {
	not license.allow with input as {"components": [
		{"name": "a", "license": "MIT"},
		{"name": "b", "license": "GPL-3.0-only"},
	]}
}

reviewed := "sha256:dccd26c6fd9c296daf44d0bc56bb4efc566edd4880381b3331c9a63e6e471338"

test_reviewed_notice_hash_is_neutral if license.allow with input as comp($"Apache-2.0 AND {reviewed}")

test_unreviewed_hash_denied if {
	unknown := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	not license.allow with input as comp($"Apache-2.0 AND {unknown}")
}

test_reviewed_hash_alone_is_not_a_license if not license.allow with input as comp(reviewed)

# Python client packages (scope pypi-client): PSF-2.0 and the named exceptions pass there only.
client(name, l) := {"components": [{"name": name, "version": "1", "license": l, "scope": "pypi-client"}]}

test_client_psf_passes_only_in_client_scope if {
	license.allow with input as client("typing-extensions", "PSF-2.0")
	license.allow with input as client("x", "MIT AND PSF-2.0")
	not license.allow with input as comp("PSF-2.0")
	not license.allow with input as {"components": [{"name": "x", "license": "PSF-2.0", "scope": "pypi"}]}
}

test_client_exception_is_name_and_license_exact if {
	license.allow with input as client("certifi", "MPL-2.0")
	not license.allow with input as client("certifi", "MPL-2.0 OR GPL-3.0-only")
	not license.allow with input as client("other", "MPL-2.0")
	not license.allow with input as {"components": [{"name": "certifi", "license": "MPL-2.0", "scope": "pypi"}]}
	not license.allow with input as {"components": [{"name": "certifi", "license": "MPL-2.0"}]}
}

test_client_scope_still_denies_copyleft if {
	not license.allow with input as client("x", "GPL-3.0-only")
	not license.allow with input as client("x", "LGPL-2.1-or-later")
	not license.allow with input as client("x", "NOASSERTION")
}
