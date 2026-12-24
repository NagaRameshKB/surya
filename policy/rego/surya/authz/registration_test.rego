package surya.authz_test

import rego.v1

import data.surya.authz

# Agent registration, section 5.
with_agent(r, registration, name) := object.union(r, {
	"agent": {
		"registration": registration, "name": name, "external": true, "version": "v1",
		"tools": ["pay/read"], "functions": ["pay__read", "tax"],
	},
	"resource": object.union({"tool": "pay/read", "run_id": "r-1", "version": "v1"}, r.resource),
})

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
	r := req(["security_reviewer"], "prod", "mfa", "agent.confirm_login")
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

with_required(action, res) := with_agent(
	object.union(req(["agent_client"], "dev", "", action), {"resource": res}),
	"required", "refunds",
)

test_agent_calls_only_recorded_tools if {
	reason := "the tool is not in the agent's record"
	some action in ["tool.call.read", "tool.call.write"]
	reason in authz.deny with input as with_required(action, {"tool": "pay/issue"})
	reason in authz.deny with input as with_required(action, {"tool": ""})
	reason in authz.deny with input as json.remove(with_required(action, {}), ["agent/tools"])
	not reason in authz.deny with input as with_required(action, {"tool": "", "listing": true})
	report := with_agent(with_res(req(["agent_client"], "dev", "", action), "tool", "pay/issue"), "report", "refunds")
	authz.decision.allow with input as report
}

test_agent_calls_need_a_run if {
	some action in ["tool.call.read", "tool.call.write", "llm.invoke"]
	"the agent's calls need a run id" in authz.deny with input as with_required(action, {"run_id": ""})
	authz.decision.allow with input as with_required(action, {})
}

test_only_reviewed_functions_offered if {
	authz.decision.allow with input as with_required("llm.invoke", {"functions": ["pay__read", "tax"]})
	reason := "the function shell is neither a tool of the agent nor declared local"
	reason in authz.deny with input as with_required("llm.invoke", {"functions": ["tax", "shell"]})
}

test_run_states_the_reviewed_version if {
	reason := "the stated version is not the reviewed one"
	reason in authz.deny with input as with_required("run.register", {"version": "v2"})
	authz.decision.allow with input as with_required("run.register", {})
}

# The orchestrator's own agents are held to their tools; the rest is for external agents.
test_builtin_agents_are_held_to_their_tools if {
	r := with_res(req(["agent_runtime"], "dev", "", "tool.call.read"), "run_id", "")
	builtin := object.union(with_agent(r, "required", "triage"), {"agent": {"external": false}})
	authz.decision.allow with input as builtin
	"the tool is not in the agent's record" in authz.deny with input as with_res(builtin, "tool", "pay/issue")
}

# Section 9: neither the launcher nor the agent's operators decide its calls.
test_agents_own_team_cannot_decide if {
	r := req(["hitl_reviewer"], "dev", "pwd", "hitl.decide")
	authz.decision.allow with input as with_res(r, "launched_by", "someone-else")
	authz.decision.allow with input as with_res(r, "operators", ["someone-else"])
	me := r.principal.subject
	"reviewer launched the run" in authz.deny with input as with_res(r, "launched_by", me)
	"reviewer is an operator of the agent" in authz.deny with input as with_res(r, "operators", ["someone-else", me])
}

# Section 6: the security review of a production release, and of a login there.
test_security_review if {
	r := req(["security_reviewer"], "prod", "mfa", "agent.review")
	authz.decision.allow with input as r
	me := r.principal.subject
	"whoever asked for a release cannot review it" in authz.deny with input as with_res(r, "requested_by", me)
	"reviewer is an operator of the agent" in authz.deny with input as with_res(r, "operators", [me])
	no_mfa := req(["security_reviewer"], "dev", "pwd", "agent.review")
	"a security review requires MFA (acr)" in authz.deny with input as no_mfa
	not authz.decision.allow with input as req(["tenant_admin", "release_approver"], "prod", "mfa", "agent.review")
	login := req(["security_reviewer"], "prod", "mfa", "agent.confirm_login")
	authz.decision.allow with input as login
	not authz.decision.allow with input as with_res(login, "operators", [me])
	not authz.decision.allow with input as req(["tenant_admin"], "prod", "mfa", "agent.confirm_login")
}

test_new_runs_need_a_review_in_force if {
	due := {"agent": {"unreviewed": true}}
	r := object.union(with_agent(req(["agent_client"], "prod", "", "run.register"), "required", "refunds"), due)
	"the agent's security review is missing or over a year old" in authz.deny with input as r
	authz.decision.allow with input as object.union(r, {"agent": {"unreviewed": false}})
	authz.decision.allow with input as object.union(r, {"agent": {"registration": "report"}})
	authz.decision.allow with input as object.union(r, {"action": "tool.call.read"})
}
