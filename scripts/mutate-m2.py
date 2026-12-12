#!/usr/bin/env python3
# M2 Tier-A CoVe falsification: applies one known-bad change at a time, runs the test that
# should catch it, restores the file, and reports CAUGHT/SURVIVED. Usage: scripts/mutate-m2.py
import subprocess, sys
import os
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PG = R + "/scripts/pg-test.sh"
muts = [
 ("M1 partition ignores tenant", "internal/llmgw/cache/key.go",
  'p.TenantID, p.EnvironmentID, RoleScope', 'p.EnvironmentID, RoleScope',
  "go test -count=1 ./internal/llmgw/cache/ -run Partition"),
 ("M2 partition ignores role_scope", "internal/llmgw/cache/key.go",
  'p.EnvironmentID, RoleScope(p.Roles), s.CommitSHA', 'p.EnvironmentID, s.CommitSHA',
  PG + " go test -tags=integration -count=1 ./test/integration/ -run GatewaySlice"),
 ("M3 router drops the trust filter", "internal/llmgw/router/router.go",
  'if in.Tainted && !in.Quarantined && !m.Hardened {', 'if false {',
  PG + " go test -tags=dast -count=1 ./test/dast/ -run PromptInjection"),
 ("M4 audit failure ignored before call", "internal/llmgw/invoke.go",
  '''		g.settle(ctx, resv, 0)
		return Result{}, errors.Join(ErrUnavailable, err)''', '''		_ = err''',
  "go test -count=1 ./internal/llmgw/ -run AuditFailure"),
 ("M5 budget reserve without limit predicate", "internal/llmgw/budget/budget.go",
  'WHERE period_start = $1 AND spent_micro_usd + reserved_micro_usd + $2 <= limit_micro_usd`', 'WHERE period_start = $1 AND $2 > 0`',
  PG + " go test -count=1 ./internal/llmgw/budget/ -run Concurrent"),
 ("M6 plan cache accepts write tools", "internal/llmgw/cache/plan.go",
  'if t.AccessMode != "read" || t.Destructive || t.RequiresHITL {', 'if t.Destructive {',
  PG + " go test -count=1 ./internal/llmgw/cache/ -run PlanCache"),
 ("M7 failover retries after first token", "internal/llmgw/failover.go",
  '		if started {', '		if false && started {',
  "go test -count=1 ./internal/llmgw/ -run NoRetryAfterFirstToken"),
 ("M8 erasure keeps the data key", "internal/llmgw/cache/crypto.go",
  '''			`DELETE FROM surya.tenant_data_keys`,
''', '',
  PG + " go test -count=1 ./internal/llmgw/cache/ -run Tamper"),
 ("M9 caller system role admitted", "internal/llmgw/gateway.go",
  'case RoleUser, RoleAssistant:', 'case RoleUser, RoleAssistant, "system", "developer":',
  PG + " go test -tags=dast -count=1 ./test/dast/ -run PromptInjection"),
 ("M10 tainted requests cached", "internal/llmgw/cachepath.go",
  'if g.Cache == nil || p.tainted {', 'if g.Cache == nil {',
  "go test -count=1 ./internal/llmgw/ -run ToolOutput"),
 ("M11 envelope not escaped", "internal/llmgw/gateway.go",
  's = strings.ReplaceAll(s, "</untrusted_data", "&lt;/untrusted_data")', '',
  "go test -count=1 ./internal/llmgw/ -run ToolOutput"),
 ("M12 cache table loses FORCE RLS", "migrations/0005_llm_cache.sql",
  'ALTER TABLE surya.llm_cache FORCE ROW LEVEL SECURITY;', '',
  PG + " go test -tags=rls -count=1 ./test/rls/"),
 ("M13 hardening headers removed", "internal/llmgw/httpapi/server.go",
  '		h.Set("Content-Security-Policy", "default-src \'none\'; frame-ancestors \'none\'")\n', '',
  PG + " go test -tags=dast -count=1 ./test/dast/ -run InputValidation"),
]
caught = 0
for name, f, old, new, cmd in muts:
    p = R + "/" + f
    src = open(p).read()
    if src.count(old) != 1:
        print(f"SETUP-ERROR {name}: pattern count {src.count(old)}"); sys.exit(2)
    open(p, "w").write(src.replace(old, new))
    try:
        r = subprocess.run(cmd, shell=True, cwd=R, capture_output=True, text=True, timeout=600)
    finally:
        open(p, "w").write(src)
    ok = r.returncode != 0
    caught += ok
    first = next((l.strip() for l in (r.stdout + r.stderr).splitlines() if "_test.go:" in l or l.startswith("FAIL") or "error" in l.lower()), "")
    print(f"{'CAUGHT ' if ok else 'SURVIVED'} {name}  [{cmd.replace(PG+' ', '')}]  -> {first[:150]}")
print(f"{caught}/{len(muts)} mutations caught")
