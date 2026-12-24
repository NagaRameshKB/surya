package surya.authz_test

import rego.v1

import data.surya.authz

t := "11111111-1111-4111-8111-111111111111"

e := "22222222-2222-4222-8222-222222222222"

principal(roles, kind, acr) := {
	"subject": "alice", "tenant_id": t, "environment_id": e,
	"env_kind": kind, "roles": roles, "acr": acr,
}

resource(kind) := {"tenant_id": t, "environment_id": e, "env_kind": kind}

req(roles, kind, acr, action) := {
	"principal": principal(roles, kind, acr),
	"action": action,
	"resource": resource(kind),
}

# with_res returns r with resource[k] = v.
with_res(r, k, v) := object.union(r, {"resource": object.union(r.resource, {k: v})})

test_developer_can_deploy_in_dev if {
	authz.decision.allow with input as req(["developer"], "dev", "pwd", "agent.deploy")
}

test_viewer_cannot_deploy if {
	d := authz.decision with input as req(["viewer"], "dev", "pwd", "agent.deploy")
	not d.allow
	d.deny == {`action "agent.deploy" not granted by roles`}
}

test_no_roles_denied if not authz.decision.allow with input as req([], "dev", "mfa", "agent.read")

test_cross_tenant_denied if {
	r := with_res(req(["tenant_admin"], "dev", "mfa", "agent.read"), "tenant_id", "x")
	d := authz.decision with input as r
	"tenant mismatch" in d.deny
}

test_cross_environment_denied if {
	r := with_res(req(["tenant_admin"], "dev", "mfa", "agent.read"), "environment_id", "y")
	"environment mismatch" in authz.deny with input as r
}

test_testing_principal_cannot_touch_prod if {
	r := with_res(req(["tenant_admin"], "testing", "mfa", "agent.read"), "env_kind", "prod")
	"non-prod principal cannot act on prod" in authz.deny with input as r
}

test_prod_write_without_mfa_denied if {
	d := authz.decision with input as req(["operator"], "prod", "pwd", "tool.call.write")
	d.deny == {"prod changes require MFA (acr)"}
}

test_prod_write_with_mfa_allowed_but_paused_for_hitl if {
	r := with_res(req(["operator"], "prod", "mfa", "tool.call.write"), "requires_approval_for_write", true)
	d := authz.decision with input as r
	d.allow
	d.requires_hitl
}

test_prod_read_without_mfa_allowed if authz.decision.allow with input as req(["viewer"], "prod", "pwd", "agent.read")

test_halt_in_prod_without_mfa_allowed if authz.decision.allow with input as req(["operator"], "prod", "pwd", "run.halt")

test_prod_deploy_only_via_pipeline if {
	r := req(["tenant_admin"], "prod", "mfa", "agent.deploy")
	"prod deployments only through the promotion pipeline" in authz.deny with input as r
}

test_reviewer_cannot_self_approve if {
	r := with_res(req(["hitl_reviewer"], "dev", "mfa", "hitl.decide"), "requested_by", "alice")
	d := authz.decision with input as r
	d.deny == {"reviewer cannot approve their own request"}
}

test_reviewer_can_approve_others if {
	r := with_res(req(["hitl_reviewer"], "dev", "pwd", "hitl.decide"), "requested_by", "bob")
	authz.decision.allow with input as r
}

test_approvals_inbox_needs_hitl_read if {
	authz.decision.allow with input as req(["hitl_reviewer"], "prod", "pwd", "hitl.read")
	authz.decision.allow with input as req(["operator"], "dev", "pwd", "hitl.read")
	not authz.decision.allow with input as req(["viewer"], "dev", "mfa", "hitl.read")
	not authz.decision.allow with input as req(["developer"], "dev", "mfa", "hitl.read")
}

test_destructive_write_requires_hitl if {
	r := with_res(req(["operator"], "dev", "pwd", "tool.call.write"), "destructive", true)
	authz.decision.requires_hitl with input as r
}

test_flagged_write_requires_hitl if {
	r := with_res(req(["operator"], "dev", "pwd", "tool.call.write"), "requires_hitl", true)
	authz.decision.requires_hitl with input as r
}

test_plain_dev_write_no_hitl if {
	d := authz.decision with input as req(["operator"], "dev", "pwd", "tool.call.write")
	d.allow
	not d.requires_hitl
}

test_read_never_requires_hitl if {
	r := with_res(req(["operator"], "dev", "pwd", "tool.call.read"), "destructive", true)
	not authz.decision.requires_hitl with input as r
}

test_agent_runtime_may_invoke_llm_but_not_deploy if {
	authz.decision.allow with input as req(["agent_runtime"], "prod", "pwd", "llm.invoke")
	not authz.decision.allow with input as req(["agent_runtime"], "dev", "pwd", "agent.deploy")
}

test_viewer_cannot_invoke_llm if not authz.decision.allow with input as req(["viewer"], "dev", "mfa", "llm.invoke")

test_llm_invoke_is_not_mutating if {
	d := authz.decision with input as req(["developer"], "prod", "pwd", "llm.invoke")
	d.allow
	not d.requires_hitl
}

test_agent_runtime_tool_calls_granted if {
	authz.decision.allow with input as req(["agent_runtime"], "dev", "", "tool.call.read")
	authz.decision.allow with input as req(["agent_runtime"], "dev", "", "tool.call.write")
	not authz.decision.allow with input as req(["agent_runtime"], "dev", "", "hitl.decide")
}

test_prod_write_with_consumed_approval_allowed_without_mfa if {
	r := with_res(req(["agent_runtime"], "prod", "", "tool.call.write"), "hitl_approved", true)
	authz.decision.allow with input as r
}

test_hitl_approved_flag_does_not_waive_mfa_for_other_actions if {
	r := with_res(req(["tenant_admin"], "prod", "pwd", "secret.lease"), "hitl_approved", true)
	"prod changes require MFA (acr)" in authz.deny with input as r
}

test_run_halt_needs_no_mfa if {
	authz.decision.allow with input as req(["operator"], "prod", "pwd", "run.halt")
	not authz.decision.allow with input as req(["developer"], "dev", "mfa", "run.halt")
}

test_global_halt_platform_operator_with_mfa_only if {
	authz.decision.allow with input as req(["platform_operator"], "prod", "mfa", "killswitch.halt_global")
	no_mfa := req(["platform_operator"], "dev", "pwd", "killswitch.halt_global")
	"global kill-switch actions require MFA (acr)" in authz.deny with input as no_mfa
	not authz.decision.allow with input as req(["tenant_admin"], "prod", "mfa", "killswitch.halt_global")
}

test_stopped_agent_is_resumed_by_someone_else if {
	r := with_res(req(["operator"], "dev", "pwd", "agent.resume"), "requested_by", "someone-else")
	authz.decision.allow with input as r
	reason := "a stopped agent must be resumed by a second person"
	reason in authz.deny with input as with_res(r, "requested_by", r.principal.subject)
	not authz.decision.allow with input as req(["operator"], "prod", "pwd", "agent.resume")
	authz.decision.allow with input as req(["tenant_admin"], "prod", "mfa", "agent.resume")
	every role in ["agent_client", "agent_runtime", "developer", "viewer", "platform_operator"] {
		not authz.decision.allow with input as req([role], "dev", "mfa", "agent.resume")
	}
}

test_automatic_stop_is_resumed_by_security if {
	authz.decision.allow with input as req(["security_reviewer"], "prod", "mfa", "agent.resume_automatic")
	not authz.decision.allow with input as req(["security_reviewer"], "prod", "pwd", "agent.resume_automatic")
	every role in ["operator", "tenant_admin", "agent_client", "platform_operator"] {
		not authz.decision.allow with input as req([role], "dev", "mfa", "agent.resume_automatic")
	}
}

test_global_lift_needs_a_second_operator if {
	r := req(["platform_operator"], "prod", "mfa", "killswitch.lift_global")
	self := with_res(r, "requested_by", r.principal.subject)
	"a global lift must be confirmed by a second operator" in authz.deny with input as self
	authz.decision.allow with input as with_res(r, "requested_by", "someone-else")
}

test_release_roles if {
	authz.decision.allow with input as req(["release_manager"], "testing", "pwd", "release.promote")
	authz.decision.allow with input as req(["release_manager"], "prod", "mfa", "release.rollback")
	authz.decision.allow with input as req(["developer"], "testing", "pwd", "release.evaluate")
	not authz.decision.allow with input as req(["developer"], "testing", "pwd", "release.promote")
	not authz.decision.allow with input as req(["release_approver"], "prod", "mfa", "release.promote")
	authz.decision.allow with input as req(["viewer"], "prod", "pwd", "release.read")
}

test_prod_release_actions_need_mfa if {
	some action in ["release.promote", "release.approve", "release.rollback"]
	r := req(["tenant_admin"], "prod", "pwd", action)
	"prod changes require MFA (acr)" in authz.deny with input as r
}

test_approver_cannot_approve_own_promotion if {
	r := req(["release_approver"], "prod", "mfa", "release.approve")
	self := with_res(r, "requested_by", "alice")
	"approver cannot approve their own promotion" in authz.deny with input as self
	authz.decision.allow with input as with_res(r, "requested_by", "bob")
}

test_environment_manage_is_tenant_level if {
	r := with_res(req(["tenant_admin"], "dev", "mfa", "environment.manage"), "environment_id", "other")
	authz.decision.allow with input as r
	base := req(["tenant_admin"], "dev", "pwd", "environment.manage")
	prod := with_res(with_res(base, "env_kind", "prod"), "environment_id", "x")
	authz.deny == {"prod changes require MFA (acr)"} with input as prod
	not authz.decision.allow with input as with_res(r, "tenant_id", "x")
	not authz.decision.allow with input as req(["operator"], "dev", "mfa", "environment.manage")
}

test_github_bind_needs_admin_and_mfa if {
	authz.decision.allow with input as req(["tenant_admin"], "dev", "mfa", "github.bind")
	"repository bindings require MFA (acr)" in authz.deny with input as req(["tenant_admin"], "dev", "pwd", "github.bind")
	not authz.decision.allow with input as req(["release_manager"], "dev", "mfa", "github.bind")
}

test_tenant_level_scope_does_not_leak_to_other_actions if {
	r := with_res(req(["tenant_admin"], "dev", "mfa", "release.promote"), "environment_id", "other")
	"environment mismatch" in authz.deny with input as r
	p := with_res(req(["tenant_admin"], "testing", "mfa", "release.promote"), "env_kind", "prod")
	"non-prod principal cannot act on prod" in authz.deny with input as p
}

with_profile(r, p) := object.union(r, {"env": {"profile": p}})

test_default_profile_when_absent if {
	authz.decision.allow with input as req(["developer"], "dev", "pwd", "agent.deploy")
	authz.decision.allow with input as with_profile(req(["developer"], "dev", "pwd", "agent.deploy"), "default")
}

test_unknown_profile_denies_everything if {
	r := with_profile(req(["tenant_admin"], "dev", "mfa", "agent.read"), "lenient")
	"unknown policy profile \"lenient\"" in authz.deny with input as r
}

test_strict_profile_needs_mfa_for_changes if {
	r := with_profile(req(["developer"], "dev", "pwd", "agent.deploy"), "strict")
	"strict profile: every change requires MFA (acr)" in authz.deny with input as r
	authz.decision.allow with input as with_profile(req(["developer"], "dev", "mfa", "agent.deploy"), "strict")
	authz.decision.allow with input as with_profile(req(["viewer"], "dev", "pwd", "agent.read"), "strict")
}

test_strict_profile_pauses_every_write_tool if {
	w := req(["agent_runtime"], "dev", "", "tool.call.write")
	not authz.requires_hitl with input as w
	authz.requires_hitl with input as with_profile(w, "strict")
	authz.decision.allow with input as with_profile(w, "strict")
	review := with_profile(req(["hitl_reviewer"], "dev", "pwd", "hitl.decide"), "strict")
	"strict profile: every change requires MFA (acr)" in authz.deny with input as review
	approved := with_res(with_profile(w, "strict"), "hitl_approved", true)
	authz.decision.allow with input as approved
}

test_agent_client_registers_runs_and_calls_tools if {
	authz.decision.allow with input as req(["agent_client"], "dev", "", "run.register")
	authz.decision.allow with input as req(["agent_client"], "dev", "", "llm.invoke")
	authz.decision.allow with input as req(["agent_client"], "dev", "", "tool.call.write")
	not authz.decision.allow with input as req(["agent_client"], "dev", "", "run.start")
	not authz.decision.allow with input as req(["agent_client"], "dev", "", "hitl.read")
	not authz.decision.allow with input as req(["agent_client"], "dev", "", "hitl.decide")
}

test_run_register_roles if {
	authz.decision.allow with input as req(["developer"], "prod", "pwd", "run.register")
	authz.decision.allow with input as req(["operator"], "dev", "pwd", "run.register")
	authz.decision.allow with input as req(["tenant_admin"], "dev", "pwd", "run.register")
	not authz.decision.allow with input as req(["viewer"], "dev", "pwd", "run.register")
	not authz.decision.allow with input as req(["agent_runtime"], "dev", "", "run.register")
}
