# METADATA
# title: SURYA RBAC + ABAC authorization (M1, llm.invoke M2, tool calls M3, kill switch M4, releases M5)
# description: >-
#   Input: {principal: {subject, tenant_id, environment_id, env_kind, roles, acr},
#           action, resource: {tenant_id, environment_id, env_kind, requires_hitl,
#           destructive, requires_approval_for_write, requested_by, launched_by, operators, hitl_approved, agent,
#           tool, listing, functions, run_id, version},
#           env: {profile}, agent: {registration, name, tampered, external, tools, functions, version}}.
#   Undefined or erroneous evaluation is treated as deny by internal/authz.
package surya.authz

import rego.v1

permissions := {
	"viewer": {"agent.read", "run.read", "audit.read", "release.read"},
	"developer": {
		"agent.read", "run.read", "audit.read", "agent.deploy", "run.start", "run.register",
		"tool.call.read", "llm.invoke", "release.read", "release.evaluate",
	},
	"operator": {
		"agent.read", "run.read", "audit.read", "run.start", "run.register", "run.halt",
		"tool.call.read", "tool.call.write", "llm.invoke", "hitl.read", "agent.resume",
	},
	# hitl.read: the approvals inbox (pending gated calls and their arguments).
	"hitl_reviewer": {"run.read", "hitl.read", "hitl.decide"},
	"auditor": {"audit.read", "audit.verify", "release.read"},
	# Release pipeline (M5): promotion needs approvals from release approvers other than the
	# requester; rollback is a single release-manager action.
	"release_manager": {
		"agent.read", "run.read", "release.read", "agent.deploy", "release.evaluate",
		"release.promote", "release.rollback", "release.review",
	},
	"release_approver": {"release.read", "release.approve", "release.review"},
	# Security review of agents that go to production, and of the logins they get there. No other
	# role has these, so whoever sets an agent up cannot also review it.
	"security_reviewer": {
		"agent.read", "release.read", "release.review", "agent.review", "agent.confirm_login",
		"agent.resume_automatic",
	},
	"tenant_admin": {
		"agent.read", "run.read", "audit.read", "agent.deploy", "run.start", "run.register", "run.halt",
		"tool.call.read", "tool.call.write", "hitl.read", "hitl.decide", "environment.manage",
		"secret.lease", "audit.verify", "llm.invoke", "release.read", "release.evaluate",
		"release.promote", "release.rollback", "release.approve", "github.bind",
		"environment.loosen", "agent.bind_login", "agent.resume", "release.review",
	},
	# Workload identity of agent runs (M3 orchestrator). Every write it makes is paused for a
	# human approval by the MCP gateway (invariant 5).
	"agent_runtime": {"llm.invoke", "tool.call.read", "tool.call.write"},
	# Workload identity of an agent outside the orchestrator (OSS-03 client adapters). It
	# registers its own runs, but unlike agent_runtime it can never act on behalf of a human
	# (the MCP gateway honours dev.surya/onBehalfOf only from agent_runtime).
	"agent_client": {"llm.invoke", "tool.call.read", "tool.call.write", "run.register"},
	# Platform staff who may stop the whole platform (M4). Lifting needs two of them.
	"platform_operator": {"run.halt", "killswitch.halt_global", "killswitch.lift_global"},
}

# Platform-wide kill-switch actions: a strong factor always, in every environment kind.
global_killswitch := {"killswitch.halt_global", "killswitch.lift_global"}

# Actions that change state in the target environment.
mutating := {
	"agent.deploy", "tool.call.write", "environment.manage", "secret.lease", "hitl.decide",
	"release.promote", "release.approve", "release.rollback", "github.bind",
	"agent.bind_login", "agent.confirm_login", "agent.resume", "agent.review",
	"agent.resume_automatic",
}

# Tenant-level configuration (M5): not bound to the principal's environment. The target
# environment's kind is in the resource, so changing a prod environment still needs MFA.
tenant_level := {"environment.manage", "environment.loosen", "github.bind"}

strong_acr := {"mfa", "phr", "phrh"}

# Rule 26 (M6): the environment's policy profile, looked up server-side from the environment
# the action targets. "default" is the base rules; "strict" adds MFA for every change and a
# human approval for every non-read tool call. Any other name denies everything.
known_profiles := {"default", "strict"}

profile := object.get(input, ["env", "profile"], "default")

# Agent registration (docs/design/agent-registration.md, section 5): what an agent does through
# the gateways. input.agent is resolved server-side from the caller's login.
agent_actions := {"llm.invoke", "tool.call.read", "tool.call.write", "run.register"}

known_registrations := {"report", "required"}

registration := object.get(input, ["agent", "registration"], "report")

agent_name := object.get(input, ["agent", "name"], "")

# What a registered agent may do where registration is required (section 5, rules 3 to 5). A
# call that does not say which tool or run it is for is refused.
enforced if {
	registration == "required"
	agent_name != ""
}

tool_calls := {"tool.call.read", "tool.call.write"}

# Decisions that the person who asked for them cannot take, with the reason of the refusal.
second_person := {
	"release.approve": "approver cannot approve their own promotion",
	"hitl.decide": "reviewer cannot approve their own request",
	"agent.resume": "a stopped agent must be resumed by a second person",
	"killswitch.lift_global": "a global lift must be confirmed by a second operator",
	"agent.review": "whoever asked for a release cannot review it",
	"agent.confirm_login": "a production login must be confirmed by a second person",
	"environment.loosen": "opening an environment needs a second tenant admin",
}

granted contains action if {
	some role in input.principal.roles
	some action in permissions[role]
}

# METADATA
# scope: document
# description: Reasons the request is denied; empty means allowed.
# entrypoint: true
deny contains "tenant mismatch" if input.resource.tenant_id != input.principal.tenant_id

deny contains "environment mismatch" if {
	not input.action in tenant_level
	input.resource.environment_id != input.principal.environment_id
}

deny contains "non-prod principal cannot act on prod" if {
	not input.action in tenant_level
	input.resource.env_kind == "prod"
	input.principal.env_kind != "prod"
}

deny contains "repository bindings require MFA (acr)" if {
	input.action == "github.bind"
	not input.principal.acr in strong_acr
}

deny contains "the agent's security review is missing or over a year old" if {
	enforced
	input.action == "run.register"
	input.agent.unreviewed
}

deny contains second_person[input.action] if input.resource.requested_by == input.principal.subject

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

deny contains "reviewer launched the run" if {
	input.action == "hitl.decide"
	input.resource.launched_by == input.principal.subject
}

deny contains "reviewer is an operator of the agent" if {
	input.action in {"hitl.decide", "agent.review", "agent.confirm_login"}
	input.principal.subject in input.resource.operators
}

deny contains "global kill-switch actions require MFA (acr)" if {
	input.action in global_killswitch
	not input.principal.acr in strong_acr
}

# Rule 26 (M6): see known_profiles.
deny contains $"unknown policy profile \"{profile}\"" if not profile in known_profiles

deny contains $"unknown agent registration setting \"{registration}\"" if {
	input.action in agent_actions
	not registration in known_registrations
}

deny contains "the agent's registration does not verify" if {
	input.action in agent_actions
	input.agent.tampered == true
}

deny contains "only registered agents may act in this environment" if {
	input.action in agent_actions
	registration == "required"
	agent_name == ""
}

# A person's roles on an agent's login would let it do more than was reviewed.
deny contains $"a registered agent's login cannot also hold the role {role}" if {
	input.action in agent_actions
	registration == "required"
	agent_name != ""
	some role in input.principal.roles
	permissions[role]
	not role in {"agent_client", "agent_runtime"}
}

deny contains "the login belongs to another agent" if {
	input.action in agent_actions
	agent_name != ""
	claimed := object.get(input.resource, "agent", agent_name)
	claimed != agent_name
}

deny contains "the tool is not in the agent's record" if {
	enforced
	input.action in tool_calls
	not input.resource.listing
	not object.get(input.resource, "tool", "") in object.get(input.agent, "tools", [])
}

deny contains "the agent's calls need a run id" if {
	enforced
	input.agent.external
	input.action in (tool_calls | {"llm.invoke"})
	not input.resource.listing
	object.get(input.resource, "run_id", "") == ""
}

deny contains $"the function {name} is neither a tool of the agent nor declared local" if {
	enforced
	input.agent.external
	input.action == "llm.invoke"
	some name in input.resource.functions
	not name in object.get(input.agent, "functions", [])
}

deny contains "the stated version is not the reviewed one" if {
	enforced
	input.agent.external
	input.action == "run.register"
	object.get(input.resource, "version", "") != object.get(input.agent, "version", "")
}

deny contains "a security review requires MFA (acr)" if {
	input.action == "agent.review"
	not input.principal.acr in strong_acr
}

deny contains "opening an environment to unregistered agents requires MFA (acr)" if {
	input.action == "environment.loosen"
	not input.principal.acr in strong_acr
}

deny contains "prod stays closed to unregistered agents" if {
	input.action == "environment.loosen"
	input.resource.env_kind == "prod"
}

# A tool write is not refused here: strict makes it pause for a human (hitl_trigger), and that
# reviewer's decision (hitl.decide, mutating) needs MFA.
deny contains "strict profile: every change requires MFA (acr)" if {
	profile == "strict"
	input.action in mutating
	input.action != "tool.call.write"
	not input.principal.acr in strong_acr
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

hitl_trigger if profile == "strict"

# METADATA
# description: The single decision document consumed by internal/authz.
# entrypoint: true
decision := {
	"allow": count(deny) == 0,
	"deny": deny,
	"requires_hitl": requires_hitl,
}
