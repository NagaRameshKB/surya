package surya.authz_test

import rego.v1

import data.surya.authz

# Agent registration, section 5.
with_agent(r, registration, name) := object.union(r, {"agent": {"registration": registration, "name": name}})

agent_acts := ["llm.invoke", "tool.call.read", "tool.call.write", "run.register"]

test_required_refuses_unregistered_callers if {
	every action in agent_acts {
		r := req(["agent_client"], "dev", "", action)
		authz.decision.allow with input as with_agent(r, "report", "")
		"only registered agents may act in this environment" in authz.deny with input as with_agent(r, "required", "")
		authz.decision.allow with input as with_agent(r, "required", "refunds")
	}
}

test_required_refuses_people_and_their_roles if {
	r := req(["tenant_admin"], "dev", "mfa", "llm.invoke")
	not authz.decision.allow with input as with_agent(r, "required", "")
	both := req(["agent_client", "operator"], "dev", "mfa", "llm.invoke")
	reason := "a registered agent's login cannot also hold the role operator"
	reason in authz.deny with input as with_agent(both, "required", "refunds")
	authz.decision.allow with input as with_agent(both, "report", "refunds")
	unknown := req(["agent_client", "offline_access"], "dev", "", "llm.invoke")
	authz.decision.allow with input as with_agent(unknown, "required", "refunds")
}

test_required_leaves_other_actions_alone if {
	r := req(["tenant_admin"], "dev", "mfa", "release.read")
	authz.decision.allow with input as with_agent(r, "required", "")
}

test_agent_cannot_use_another_name if {
	r := with_agent(req(["agent_client"], "dev", "", "llm.invoke"), "report", "refunds")
	"the login belongs to another agent" in authz.deny with input as with_res(r, "agent", "payroll")
	authz.decision.allow with input as with_res(r, "agent", "refunds")
}

test_unverified_registration_is_refused_everywhere if {
	tampered := {"agent": {"registration": "report", "name": "", "tampered": true}}
	r := object.union(req(["agent_client"], "dev", "", "llm.invoke"), tampered)
	"the agent's registration does not verify" in authz.deny with input as r
}

test_unknown_registration_setting_is_refused if {
	r := req(["agent_client"], "dev", "", "llm.invoke")
	`unknown agent registration setting "off"` in authz.deny with input as with_agent(r, "off", "refunds")
}

test_binding_logins if {
	authz.decision.allow with input as req(["tenant_admin"], "prod", "mfa", "agent.bind_login")
	not authz.decision.allow with input as req(["tenant_admin"], "prod", "pwd", "agent.bind_login")
	not authz.decision.allow with input as req(["release_manager"], "dev", "mfa", "agent.bind_login")
	r := req(["tenant_admin"], "prod", "mfa", "agent.confirm_login")
	authz.decision.allow with input as with_res(r, "requested_by", "someone-else")
	self := with_res(r, "requested_by", "alice")
	"a production login must be confirmed by a second person" in authz.deny with input as self
}

test_opening_an_environment if {
	r := req(["tenant_admin"], "testing", "mfa", "environment.loosen")
	authz.decision.allow with input as r
	authz.decision.allow with input as with_res(r, "requested_by", "someone-else")
	"opening an environment needs a second tenant admin" in authz.deny with input as with_res(r, "requested_by", "alice")
	"prod stays closed to unregistered agents" in authz.deny with input as with_res(r, "env_kind", "prod")
	pwd := req(["tenant_admin"], "testing", "pwd", "environment.loosen")
	"opening an environment to unregistered agents requires MFA (acr)" in authz.deny with input as pwd
}
