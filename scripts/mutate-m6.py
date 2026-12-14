#!/usr/bin/env python3
# M6 Tier-A CoVe falsification: applies one known-bad change at a time, runs the test that
# should catch it, restores the file, and reports CAUGHT/SURVIVED. Usage: scripts/mutate-m6.py [ID...]
# Never run it concurrently with other test runs: it edits sources in place.
import os, subprocess, sys
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PG = R + "/scripts/pg-test.sh"
CON = PG + " go test -count=1 ./internal/console/ -run "
TOOLING = "bash scripts/test-tooling.sh"
muts = [
 ("W1 console skips OPA", "internal/console/console.go",
  "\tif _, err := s.Authz.Authorize(ctx, action, res); err != nil {",
  "\tif _, err := s.Authz.Authorize(ctx, action, res); err != nil && false {", CON + "RunsAreScopedAndRedacted"),
 ("W2 per-user stream cap off", "internal/console/stream.go",
  "\tif s.streams[key] >= limit {", "\tif false && s.streams[key] >= limit {", CON + "LiveStream"),
 ("W3 CSP allows inline script", "internal/console/static.go",
  "\"default-src 'none'; script-src 'self'; ", "\"default-src 'none'; script-src 'self' 'unsafe-inline'; ",
  CON + "ConsoleUI"),
 ("W4 metrics count other environments' audit records", "internal/console/metrics.go",
  "WHERE environment_id = surya.current_environment() AND occurred_at >= $1",
  "WHERE occurred_at >= $1", CON + "MetricsSummary"),
 ("W5 tool view exposes upstream URL", "internal/console/registry.go",
  "SELECT name, split_part(name, '/', 1), access_mode", "SELECT name, server_url, access_mode",
  CON + "RegistryViews"),
 ("W6 token persisted to localStorage", "web/src/auth.ts",
  "  token = t;\n", "  token = t;\n  localStorage.setItem(\"surya.token\", t);\n", TOOLING),
 ("H1 HITL preview not redacted", "internal/orchestrator/hitl/preview.go",
  "json.Marshal(telemetry.RedactMap(m))", "json.Marshal(m); _ = telemetry.RedactMap",
  PG + " go test -count=1 ./internal/orchestrator/hitl/ -run Preview"),
 ("T1 trace summary not redacted", "internal/telemetry/trace.go",
  "clip(Redact(d.Summary), MaxSummaryRunes)", "clip(d.Summary, MaxSummaryRunes)",
  PG + " go test -count=1 ./internal/telemetry/ -run RecordRedactsStoresAndScopes"),
 ("T2 trace storage failure ignored", "internal/orchestrator/trace.go",
  "\t_, err := a.Traces.Record(ctx, d)\n\treturn err", "\t_, _ = a.Traces.Record(ctx, d)\n\treturn nil",
  PG + " go test -count=1 ./internal/orchestrator/ -run Trace"),
 ("P1 strict profile does not pause writes (policy)", "policy/rego/surya/authz/authz.rego",
  "hitl_trigger if profile == \"strict\"", "hitl_trigger if profile == \"strict-off\"", "make test-policy"),
 ("P2 per-run budget cap off", "internal/llmgw/budget/budget.go",
  "\tif used+amount > limit {\n\t\treturn ErrRunCap", "\tif false && used+amount > limit {\n\t\treturn ErrRunCap",
  PG + " go test -count=1 ./internal/llmgw/budget/ -run PerRunCap"),
 ("P3 foreign secret backend accepted", "internal/secrets/broker.go",
  "\tif req.Backend == EnvironmentBackend || req.Backend == want {",
  "\tif req.Backend == EnvironmentBackend || req.Backend == want || req.Backend != \"\" {",
  PG + " go test -count=1 ./internal/secrets/ -run EnvironmentBackendBinding"),
 ("S1 sentinel never flags (red-team end to end)", "internal/sentinel/sentinel.go",
  "\treturn f, q\n}", "\treturn 1.01, 1.01\n}", "make test-redteam"),
 # S2: run against `make test-chaos` first, this survived: with PostgreSQL cut the credential
 # lease (also in PostgreSQL) fails right after, so no call leaves anyway. The unit suite
 # isolates the audit-before-call rule (invariant 7) and is the target here.
 ("S2b audit failure ignored (unit, invariant 7)", "internal/mcpgw/call.go",
  "\t}}); err != nil {\n\t\treturn nil, rpcErr(codeUnavailable, \"audit unavailable\", nil)",
  "\t}}); err != nil && false {\n\t\treturn nil, rpcErr(codeUnavailable, \"audit unavailable\", nil)",
  PG + " go test -count=1 ./internal/mcpgw/"),
 ("D1 air-gap verify accepts unlisted files", "deploy/airgap/verify.sh",
  "[[ -z \"$extra\" ]] || { echo", "[[ -n \"$extra\" || -z \"$extra\" ]] || { echo", TOOLING),
 ("D2 air-gap verify accepts incomplete bundles", "deploy/airgap/verify.sh",
  "if [[ \"$missing\" != \"none\" && \"$allow\" != 1 ]]; then", "if false; then", TOOLING),
 ("D2b air-gap verify accepts unsigned bundles", "deploy/airgap/verify.sh",
  "if [[ -z \"$pub\" && -z \"$ident\" && \"$unsigned\" != 1 ]]; then", "if false; then", TOOLING),
 ("D3 compose image by tag only", "deploy/compose/compose.yaml",
  "nats:2.12.4-alpine@sha256:31c6ed3b2da61645aaa3ad9217b5a52b34b6ebd555ecb71259cd7723c59ae1ea",
  "nats:2.12.4-alpine", TOOLING),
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
        r = subprocess.run(cmd, shell=True, cwd=R, capture_output=True, text=True, timeout=1800)
    finally:
        open(p, "w").write(src)
    ok = r.returncode != 0
    caught += ok
    run += 1
    first = next((l.strip() for l in (r.stdout + r.stderr).splitlines() if "_test.go:" in l or l.startswith("FAIL") or "error" in l.lower()), "")
    print(f"{'CAUGHT ' if ok else 'SURVIVED'} {name}  [{cmd.replace(PG+' ', '')}]  -> {first[:150]}", flush=True)
print(f"{caught}/{run} mutations caught")
sys.exit(0 if caught == run else 1)
