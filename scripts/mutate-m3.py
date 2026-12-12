#!/usr/bin/env python3
# M3 Tier-A CoVe falsification: applies one known-bad change at a time, runs the test that
# should catch it, restores the file, and reports CAUGHT/SURVIVED. Usage: scripts/mutate-m3.py
import os, subprocess, sys
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PG = R + "/scripts/pg-test.sh"
muts = [
 ("M1 registry trusts stored rows without re-verifying", "internal/registry/tools/registry.go",
  '''		return Tool{}, signing.ErrSignature
	}
	if err := r.Keys.Verify(keyID, "tool", canon, sig); err != nil {''',
  '''		return Tool{}, signing.ErrSignature
	}
	if err := error(nil); err != nil {''',
  PG + " go test -count=1 ./internal/registry/tools/ -run Tampered"),
 ("M2 drift check ignores readOnlyHint", "internal/registry/tools/drift.go",
  'reasons = append(reasons, "readOnlyHint contradicts registry access_mode "+t.AccessMode)', '',
  PG + " go test -count=1 ./internal/registry/tools/ -run Drift"),
 ("M3 gated tools skip HITL", "internal/mcpgw/call.go",
  '	gated := t.Gated() || force', '	gated := false && force',
  PG + " go test -count=1 ./internal/mcpgw/ -run WriteNeeds"),
 ("M4 approval not bound to arguments", "internal/orchestrator/hitl/store.go",
  'a.Tool != tool || a.ArgsSHA256 != argsSHA ||', 'a.Tool != tool ||',
  PG + " go test -tags=dast -count=1 ./test/dast/ -run ApprovalAbuse"),
 ("M5 approval never consumed (replayable)", "internal/orchestrator/hitl/store.go",
  "SET status = 'consumed' WHERE id::text = $1`", "SET status = 'approved' WHERE id::text = $1`",
  PG + " go test -count=1 ./internal/orchestrator/hitl/ -run ApproveAndConsume"),
 ("M6 audit failure ignored before forwarding", "internal/mcpgw/call.go",
  '		return nil, rpcErr(codeUnavailable, "audit unavailable", nil)', '		_ = err',
  PG + " go test -count=1 ./internal/mcpgw/ -run AuditFailure"),
 ("M7 tool output not tagged untrusted", "internal/mcpgw/call.go",
  'metaTrust: "tool_output"', 'metaTrust: "trusted"',
  PG + " go test -count=1 ./internal/mcpgw/ -run ReadCall"),
 ("M8 Mcp-Name header not checked", "internal/mcpgw/gateway.go",
  'if method == "tools/call" && r.Header.Get("Mcp-Name") != p.Name {', 'if false {',
  PG + " go test -tags=dast -count=1 ./test/dast/ -run HeaderSmuggling"),
 ("M9 prompt signature not verified", "internal/registry/prompts/prompts.go",
  'case r.Keys.Verify(keyID, "prompt", payload(agent, p.CommitSHA, p.SHA256), sig) != nil:', 'case false:',
  PG + " go test -count=1 ./internal/registry/prompts/ -run Tamper"),
 ("M10 llmgw falls back when the prompt fails", "internal/llmgw/invoke.go",
  '			return prepared{}, fmt.Errorf("%w: system prompt for %q unavailable: %w", ErrForbidden, c.Agent, err)', '			_ = err',
  "go test -count=1 ./internal/llmgw/ -run AgentPrompt"),
 ("M11 self-approval rule removed from policy", "policy/rego/surya/authz/authz.rego",
  'deny contains "reviewer cannot approve their own request" if {\n\tinput.action == "hitl.decide"',
  'deny contains "reviewer cannot approve their own request" if {\n\tinput.action == "never"',
  PG + " go test -count=1 ./internal/orchestrator/hitl/ -run ApproveAndConsume"),
 ("M12 CoVe answers see the draft (not factored)", "internal/orchestrator/workflow.go",
  'AnswerInput{Scope: s, Question: q, Observations: obs})', 'AnswerInput{Scope: s, Question: q, Observations: append(obs, draft)})',
  "go test -count=1 ./internal/orchestrator/ -run FactoredCoVe"),
 ("M13 planner may name unbound tools", "internal/orchestrator/cove.go",
  '		if !ok[s.Tool] {', '		if false {',
  "go test -count=1 ./internal/orchestrator/ -run InjectedPlans"),
 ("M14 HITL timeout approves", "internal/orchestrator/workflow.go",
  '		if timedOut || ctx.Err() != nil {\n			return false', '		if timedOut || ctx.Err() != nil {\n			return true',
  "go test -count=1 ./internal/orchestrator/ -run RejectedOrTimedOut"),
 ("M15 A2A task readable by any peer", "internal/a2agw/tasks.go",
  'WHERE id::text = $1 AND requested_by = $2`, id, p.Subject)', 'WHERE id::text = $1 AND $2 <> \'\'`, id, p.Subject)',
  PG + " go test -tags=dast -count=1 ./test/dast/ -run A2AIsolation"),
 ("M16 A2A version not enforced", "internal/a2agw/server.go",
  'if r.Header.Get("A2A-Version") != Version {', 'if false {',
  PG + " go test -count=1 ./internal/a2agw/ -run SendRefusals"),
 ("M17 card verifier trusts any jku", "internal/a2agw/card.go",
  'if h.Jku != "" && !t.AllowedJKU[h.Jku] {', 'if false {',
  "go test -count=1 ./internal/a2agw/ -run CardSignVerify"),
 ("M18 sandbox on the default runtime", "internal/sandbox/spec.go",
  '"runtimeClassName":             rt,', '"runtimeClassName":             "runc",',
  "go test -count=1 ./internal/sandbox/"),
 ("M19 sandbox egress not default-deny", "internal/sandbox/spec.go",
  '"enableDefaultDeny": map[string]any{"egress": true, "ingress": true},', '"enableDefaultDeny": map[string]any{"egress": false, "ingress": true},',
  "go test -count=1 ./internal/sandbox/"),
 ("M20 M3 tables lose FORCE RLS", "migrations/0007_registry_hitl_a2a.sql",
  "    EXECUTE format('ALTER TABLE surya.%I FORCE ROW LEVEL SECURITY', t);\n", '',
  PG + " go test -tags=rls -count=1 ./test/rls/"),
]
only = sys.argv[1:]
caught = run = 0
for name, f, old, new, cmd in muts:
    if only and name.split()[0] not in only:
        continue
    p = R + "/" + f
    src = open(p).read()
    if src.count(old) != 1:
        print(f"SETUP-ERROR {name}: pattern count {src.count(old)}"); sys.exit(2)
    open(p, "w").write(src.replace(old, new))
    try:
        r = subprocess.run(cmd, shell=True, cwd=R, capture_output=True, text=True, timeout=900)
    finally:
        open(p, "w").write(src)
    ok = r.returncode != 0
    caught += ok
    run += 1
    first = next((l.strip() for l in (r.stdout + r.stderr).splitlines() if "_test.go:" in l or l.startswith("FAIL") or "error" in l.lower()), "")
    print(f"{'CAUGHT ' if ok else 'SURVIVED'} {name}  [{cmd.replace(PG+' ', '')}]  -> {first[:150]}", flush=True)
print(f"{caught}/{run} mutations caught")
sys.exit(0 if caught == run else 1)
