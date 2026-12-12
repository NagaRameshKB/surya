#!/usr/bin/env python3
# M4 Tier-A CoVe falsification: applies one known-bad change at a time, runs the test that
# should catch it, restores the file, and reports CAUGHT/SURVIVED. Usage: scripts/mutate-m4.py
import os, subprocess, sys
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PG = R + "/scripts/pg-test.sh"
KS = "go test -count=1 ./internal/killswitch/ -run "
DAST = PG + " go test -tags=dast -count=1 ./test/dast/ -run "
muts = [
 ("K1 forged global RESUMED accepted (signature unchecked)", "internal/killswitch/apply.go",
  "\tif p, err := s.Verify(raw); err == nil && !deleted && p.GetScope() == suryav1.HaltScope_HALT_SCOPE_GLOBAL {",
  "\tvar sh suryav1.SignedHalt\n\t_ = proto.Unmarshal(raw, &sh)\n\tp := &suryav1.HaltPayload{}\n"
  "\tif err := proto.Unmarshal(sh.GetPayload(), p); err == nil && !deleted && p.GetScope() == suryav1.HaltScope_HALT_SCOPE_GLOBAL {",
  KS + "'GlobalFailClosed'"),
 ("K2 one confirmer is enough to resume", "internal/killswitch/apply.go",
  "\tminConfirmers  = 2", "\tminConfirmers  = 1",
  KS + "'GlobalFailClosed|DualConfirmed'"),
 ("K3 replayed older global value accepted", "internal/killswitch/apply.go",
  "\t\tok = false // replay of an older value", "\t\t_ = ok // replay of an older value",
  KS + "'GlobalFailClosed'"),
 ("K4 heartbeat silence ignored", "internal/killswitch/state.go",
  "\tcase !s.watching || s.now().Sub(s.lastBeat) > s.maxSilence:", "\tcase !s.watching:",
  KS + "'Heartbeat'"),
 ("K5 deleting a run halt un-halts the run", "internal/killswitch/apply.go",
  "\tif !strings.HasPrefix(key, runKeyPrefix) || deleted {\n\t\treturn\n\t}",
  "\tif !strings.HasPrefix(key, runKeyPrefix) {\n\t\treturn\n\t}\n\tif deleted {\n\t\ts.mu.Lock()\n"
  "\t\tdelete(s.runs, key)\n\t\ts.mu.Unlock()\n\t\treturn\n\t}",
  DAST + "HaltAbuse"),
 ("K6 requester may confirm their own lift (controller check)", "internal/killswitch/global.go",
  "\tif requester == p.Actor() {", "\tif false {",
  KS + "'DualControl|WithoutPolicy'"),
 ("K7 lift proceeds when its audit append fails", "internal/killswitch/global.go",
  "\t\t\"lift_id\": id, \"requested_by\": requester, \"reason\": req.GetReason(),\n\t}}); err != nil {\n"
  "\t\treturn errors.Join(ErrUnavailable, err)",
  "\t\t\"lift_id\": id, \"requested_by\": requester, \"reason\": req.GetReason(),\n\t}}); err != nil {\n"
  "\t\t_ = err",
  KS + "'DualControl|AuditFails'"),
 ("K8 halt blocked by an audit outage (D1 reversed)", "internal/killswitch/controller.go",
  "\tval, err := c.sign(SignKind, pl)\n\tif err != nil {\n\t\treturn rc, err\n\t}",
  "\tif rc.AuditPending {\n\t\treturn rc, ErrUnavailable\n\t}\n\tval, err := c.sign(SignKind, pl)\n"
  "\tif err != nil {\n\t\treturn rc, err\n\t}",
  KS + "'AuditOutage'"),
 ("K9 enforcer acts on unverifiable values", "internal/killswitch/enforcer.go",
  "\tp, err := e.State.Verify(en.Value())\n\tif err != nil {",
  "\tp, err := e.State.Verify(en.Value())\n\tif p == nil {\n\t\tp = &suryav1.HaltPayload{Scope: suryav1.HaltScope_HALT_SCOPE_RUN, RunId: \"forged\"}\n\t}\n\tif false && err != nil {",
  KS + "'Enforcer'"),
 ("K10 run keys not scoped by tenant", "internal/killswitch/apply.go",
  "\treturn runKeyPrefix + tenantID + \".\" + environmentID + \".\" + runID",
  "\treturn runKeyPrefix + \"any.\" + environmentID + \".\" + runID",
  KS + "'RunHaltCancelsOnlyThatRun'"),
 ("P1 global halt without MFA (policy)", "policy/rego/surya/authz/authz.rego",
  "deny contains \"global kill-switch actions require MFA (acr)\" if {",
  "deny contains \"global kill-switch actions require MFA (acr)\" if {\n\tfalse",
  "make test-policy"),
 ("P2 self-confirmed lift (policy)", "policy/rego/surya/authz/authz.rego",
  "deny contains \"a global lift must be confirmed by a second operator\" if {",
  "deny contains \"a global lift must be confirmed by a second operator\" if {\n\tfalse",
  "make test-policy"),
 ("L1 llmgw serves while halted", "internal/llmgw/invoke.go",
  "\tif err := g.Failover.halted(ctx); err != nil {\n\t\treturn Result{}, err\n\t}",
  "\t_ = g.Failover.halted",
  "go test -count=1 ./internal/llmgw/ -run 'MidStreamFailure'"),
 ("L2 llmgw call not bound to the run (stalled stream survives a halt)", "internal/llmgw/invoke.go",
  "\t\tctx, stop = b.BindRun(ctx)", "\t\t_, stop = b.BindRun(ctx)",
  "go test -count=1 ./internal/llmgw/ -run 'HaltCancelsStalled'"),
 ("L3 prompt pin mismatch ignored", "internal/llmgw/invoke.go",
  "\t\tif c.PromptSHA256 != \"\" && c.PromptSHA256 != pr.SHA256 {", "\t\tif false {",
  "go test -count=1 ./internal/llmgw/ -run PromptPin"),
 ("G1 mcpgw tool call while halted", "internal/mcpgw/call.go",
  "\t\tif err := g.Halt.Halted(ctx); err != nil {\n\t\t\treturn nil, rpcErr(codeHalted, \"halted by the kill switch\", nil)\n\t\t}",
  "\t\t_ = g.Halt.Halted",
  PG + " go test -count=1 ./internal/mcpgw/ -run HaltedCalls"),
 ("G2 sentinel flag does not force HITL", "internal/mcpgw/call.go",
  "\tgated := t.Gated() || force", "\tgated := t.Gated() || force && false",
  PG + " go test -count=1 ./internal/mcpgw/ -run SentinelFlag"),
 ("G3 forceHitl honoured only off the agent runtime", "internal/mcpgw/call.go",
  "\tforce := pr.HasRole(\"agent_runtime\") && p.metaString(metaForceHITL) == \"true\"",
  "\tforce := !pr.HasRole(\"agent_runtime\") && p.metaString(metaForceHITL) == \"true\"",
  PG + " go test -count=1 ./internal/mcpgw/ -run SentinelFlag"),
 ("A1 a2agw fails open without a kill switch", "internal/a2agw/server.go",
  "\tif s.Halt == nil || s.Halt.Halted(ctx) != nil {", "\tif s.Halt != nil && s.Halt.Halted(ctx) != nil {",
  PG + " go test -count=1 ./internal/a2agw/ -run SendRefusedWhileHalted"),
 ("V1 delegation cycles allowed", "internal/governor/governor.go",
  "\t\tif a == \"\" || slices.Contains(full[i+1:], a) {", "\t\tif a == \"\" && slices.Contains(full[i+1:], a) {",
  "go test -count=1 ./internal/governor/ -run DelegationDepthAndCycle"),
 ("V2 tool loops never suspend", "internal/governor/record.go",
  "\tif g.loops[run][sig] >= g.lim.LoopRepeats {", "\tif g.loops[run][sig] >= g.lim.LoopRepeats*100 {",
  "go test -count=1 ./internal/governor/ -run ToolLoop"),
 ("V3 governor fails open when its feed is down", "internal/governor/governor.go",
  "\tif !g.healthy {\n\t\treturn verdict(throttle,", "\tif false {\n\t\treturn verdict(throttle,",
  "go test -count=1 ./internal/governor/ -run Unhealthy"),
 ("V4 telemetry accepted on a subject outside its scope", "internal/governor/bus.go",
  "\tif m.Subject != Subject(&ev) || strings.Count(m.Subject, \".\") != 3 {", "\tif strings.Count(m.Subject, \".\") == 99 {",
  "go test -count=1 ./internal/governor/ -run MismatchedSubject"),
 ("S1 split injection only scanned per segment", "internal/sentinel/detectors.go",
  "\tjoined := normalize(strings.Join(parts, \" \")) + \" \" + normalize(strings.Join(parts, \"\"))",
  "\tjoined := \"\"\n\tfor _, p := range parts {\n\t\tjoined += normalize(p) + \"\\x00\"\n\t}",
  "go test -count=1 ./internal/sentinel/ -run SplitInjection"),
 ("S2 homoglyphs not folded", "internal/sentinel/flow.go",
  "\t\tr = fold(unicode.ToLower(r))", "\t\tr = unicode.ToLower(r)",
  "go test -count=1 ./internal/sentinel/ -run Obfuscation"),
 ("S3 sentinel score may decrease", "internal/sentinel/sentinel.go",
  "\tscore = max(score, prev)", "\t_ = prev",
  "go test -count=1 ./internal/sentinel/ -run Monotone"),
 ("S4 judge failure scores as clean", "internal/sentinel/sentinel.go",
  "\t\t\tjs, why = 1, fmt.Sprintf(\"judge failed: %v\", err)", "\t\t\tjs, why = 0, fmt.Sprintf(\"judge failed: %v\", err)",
  "go test -count=1 ./internal/sentinel/ -run 'TestJudge'"),
 ("O1 post-plan calls not quarantined", "internal/orchestrator/activities.go",
  "\tres, err := a.invoke(ctx, s, prompt, observations, true)", "\tres, err := a.invoke(ctx, s, prompt, observations, false)",
  "go test -count=1 ./internal/orchestrator/ -run PlannerNeverSees"),
 ("O2 guard error lets the run continue without HITL", "internal/orchestrator/guardflow.go",
  "\tif err != nil {\n\t\ts.ForceHITL = true\n\t\treturn \"\"\n\t}", "\tif err != nil {\n\t\treturn \"\"\n\t}",
  "go test -count=1 ./internal/orchestrator/ -run GuardFailure"),
 ("O3 prompt redeployed mid-run not detected by the guard", "internal/orchestrator/guard.go",
  "\t\tif err != nil || p.SHA256 != in.Scope.PromptSHA {", "\t\tif err != nil || p.SHA256 == \"\\x00\" {",
  "go test -count=1 ./internal/orchestrator/ -run PromptRedeployed"),
 ("O4 quarantine verdict does not stop the run", "internal/orchestrator/guardflow.go",
  "\tcase ActQuarantine:\n\t\treturn stage", "\tcase ActQuarantine:\n\t\treturn \"\"",
  "go test -count=1 ./internal/orchestrator/ -run SentinelQuarantines"),
 ("Q1 extractor accepts unknown fields", "internal/orchestrator/quarantine/extract.go",
  "\tdec.DisallowUnknownFields()", "",
  "go test -count=1 ./internal/orchestrator/quarantine/ -run ParseRejects"),
 ("Q2 extractor accepts oversized output", "internal/orchestrator/quarantine/extract.go",
  "\tif utf8.RuneCountInString(*e.Summary) > MaxSummaryRunes || len(e.Facts) > MaxFacts {",
  "\tif false {",
  "go test -count=1 ./internal/orchestrator/quarantine/ -run ParseRejects"),
 ("B1 halt propagation slowed past the SLA", "internal/killswitch/state.go",
  "func (s *State) Bind(ctx context.Context, runKey string) (context.Context, context.CancelFunc) {\n\tcctx, cancel := context.WithCancelCause(ctx)",
  "func (s *State) Bind(ctx context.Context, runKey string) (context.Context, context.CancelFunc) {\n"
  "\tinner, cancelInner := context.WithCancelCause(ctx)\n\tcctx, cancelOuter := context.WithCancelCause(context.WithoutCancel(ctx))\n"
  "\tgo func() { <-inner.Done(); time.Sleep(150 * time.Millisecond); cancelOuter(context.Cause(inner)) }()\n"
  "\tcancel := cancelInner\n\t_ = cancelOuter",
  "go test -tags=bench -count=1 ./test/bench/ -run KillSwitchLatency"),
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
