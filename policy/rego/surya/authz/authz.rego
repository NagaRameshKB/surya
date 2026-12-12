# METADATA
# title: SURYA RBAC + ABAC authorization (M1, llm.invoke M2, agent tool calls M3, kill switch M4)
# description: >-
#   Input: {principal: {subject, tenant_id, environment_id, env_kind, roles, acr},
#           action, resource: {tenant_id, environment_id, env_kind, requires_hitl,
#           destructive, requires_approval_for_write, requested_by, hitl_approved}}.
#   Undefined or erroneous evaluation is treated as deny by internal/authz.
package surya.authz

import rego.v1

permissions := {
	"viewer": {"agent.read", "run.read", "audit.read"},
	"developer": {
		"agent.read", "run.read", "audit.read", "agent.deploy", "run.start", "tool.call.read",
		"llm.invoke",
	},
	"operator": {
		"agent.read", "run.read", "audit.read", "run.start", "run.halt",
		"tool.call.read", "tool.call.write", "llm.invoke",
	},
	"hitl_reviewer": {"run.read", "hitl.decide"},
	"auditor": {"audit.read", "audit.verify"},
	"tenant_admin": {
		"agent.read", "run.read", "audit.read", "agent.deploy", "run.start", "run.halt",
		"tool.call.read", "tool.call.write", "hitl.decide", "environment.manage",
		"secret.lease", "audit.verify", "llm.invoke",
	},
	# Workload identity of agent runs (M3 orchestrator). Every write it makes is paused for a
	# human approval by the MCP gateway (invariant 5).
	"agent_runtime": {"llm.invoke", "tool.call.read", "tool.call.write"},
	# Platform staff who may stop the whole platform (M4). Lifting needs two of them.
	"platform_operator": {"run.halt", "killswitch.halt_global", "killswitch.lift_global"},
}

# Platform-wide kill-switch actions: a strong factor always, in every environment kind.
global_killswitch := {"killswitch.halt_global", "killswitch.lift_global"}

# Actions that change state in the target environment.
mutating := {"agent.deploy", "tool.call.write", "environment.manage", "secret.lease", "hitl.decide"}

strong_acr := {"mfa", "phr", "phrh"}

granted contains action if {
	some role in input.principal.roles
	some action in permissions[role]
}

# METADATA
# scope: document
# description: Reasons the request is denied; empty means allowed.
# entrypoint: true
deny contains "tenant mismatch" if input.resource.tenant_id != input.principal.tenant_id

deny contains "environment mismatch" if input.resource.environment_id != input.principal.environment_id

deny contains "non-prod principal cannot act on prod" if {
	input.resource.env_kind == "prod"
	input.principal.env_kind != "prod"
}

deny contains sprintf("action %q not granted by roles", [input.action]) if not input.action in granted

deny contains "prod changes require MFA (acr)" if {
	input.resource.env_kind == "prod"
	input.action in mutating
	not input.principal.acr in strong_acr
	not approved_tool_write
}

deny contains "prod deployments only through the promotion pipeline" if {
	input.resource.env_kind == "prod"
	input.action == "agent.deploy"
}

deny contains "reviewer cannot approve their own request" if {
	input.action == "hitl.decide"
	input.resource.requested_by == input.principal.subject
}

deny contains "global kill-switch actions require MFA (acr)" if {
	input.action in global_killswitch
	not input.principal.acr in strong_acr
}

deny contains "a global lift must be confirmed by a second operator" if {
	input.action == "killswitch.lift_global"
	input.resource.requested_by == input.principal.subject
}

# A tool write carrying a consumed human approval: the reviewer's decision already required
# MFA in prod (hitl.decide is mutating), so the strong factor is the reviewer's.
approved_tool_write if {
	input.action == "tool.call.write"
	input.resource.hitl_approved == true
}

# METADATA
# scope: document
# description: A write tool call that must pause for a human, even when allowed.
default requires_hitl := false

requires_hitl if {
	input.action == "tool.call.write"
	hitl_trigger
}

hitl_trigger if input.resource.requires_hitl == true

hitl_trigger if input.resource.destructive == true

hitl_trigger if input.resource.requires_approval_for_write == true

# METADATA
# description: The single decision document consumed by internal/authz.
# entrypoint: true
decision := {
	"allow": count(deny) == 0,
	"deny": deny,
	"requires_hitl": requires_hitl,
}
