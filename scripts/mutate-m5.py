#!/usr/bin/env python3
# M5 Tier-A CoVe falsification: applies one known-bad change at a time, runs the test that
# should catch it, restores the file, and reports CAUGHT/SURVIVED. Usage: scripts/mutate-m5.py [ID...]
import os, subprocess, sys
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PG = R + "/scripts/pg-test.sh"
REL = PG + " go test -count=1 ./internal/release/ -run "
ENV = PG + " go test -count=1 ./internal/envmgr/ -run "
GH = "go test -count=1 ./internal/release/github/ -run "
DAST = PG + " go test -tags=dast -count=1 ./test/dast/ -run ReleaseAbuse"
muts = [
 ("G1 webhook HMAC not compared", "internal/release/github/webhook.go",
  "\tif !hmac.Equal(got, m.Sum(nil)) {", "\tif false && !hmac.Equal(got, m.Sum(nil)) {",
  GH + "WebhookSignature"),
 ("G2 unprotected branch accepted", "internal/release/github/actions.go",
  "\tcase !protected:", "\tcase false && !protected:", GH + "ActionsTokenBinding"),
 ("G3 any workflow may upload", "internal/release/github/actions.go",
  "\tcase jobWF != wf:", "\tcase jobWF != wf && false:", GH + "ActionsTokenBinding"),
 ("G4 token for another commit accepted", "internal/release/github/actions.go",
  "\tcase c.SHA != commit:", "\tcase c.SHA != commit && false:", GH + "ActionsTokenBinding"),
 ("G5 foreign repository_id accepted", "internal/release/github/actions.go",
  "\tcase id != b.RepositoryID || id == 0:", "\tcase id == 0:", GH + "ActionsTokenBinding"),
 ("R1 bundle accepted for a commit no webhook reported", "internal/release/ingest.go",
  "\t\tif !seen {", "\t\tif !seen && false {", REL + "SubmitRefusals"),
 ("R2 bundle for another repository or pack path", "internal/release/ingest.go",
  "\tif bun.RepositoryID != b.RepositoryID || bun.PackPath != b.PackPath {", "\tif false {",
  REL + "SubmitRefusals"),
 ("R3 Actions token not checked against the binding", "internal/release/ingest.go",
  "\t\terr = claims.Check(b.github(), bun.CommitSHA)", "\t\t_ = claims", DAST),
 ("R4 promote a digest that is not current in the source", "internal/release/promote.go",
  "\t\tif err != nil || cur.Digest != digest {", "\t\tif err != nil {", REL + "PromotionGates"),
 ("R5 failed eval opens the gate", "internal/release/promote.go",
  "WHERE digest = $1 AND passed", "WHERE digest = $1 AND true", REL + "PromotionGates"),
 ("R6 eval older than the release opens the gate", "internal/release/promote.go",
  "AND finished_at >= $2 ORDER BY", "AND finished_at >= $2::timestamptz - interval '100 years' ORDER BY",
  REL + "PromotionGates"),
 ("R7 one approval executes a two-approval promotion", "internal/release/promote.go",
  "\t\tif pr.Approvals++; pr.Approvals < pr.Required {", "\t\tif pr.Approvals++; pr.Approvals < 1 {",
  REL + "PipelineDevTestingProdAndRollback"),
 ("R8 expired promotion still approvable", "internal/release/promote.go",
  "\t\tcase !s.now().Before(pr.ExpiresAt):", "\t\tcase false:", REL + "EndpointAllowlistAndExpiry"),
 ("R9 rollback to a digest never released in this env", "internal/release/promote.go",
  "`SELECT EXISTS (SELECT 1 FROM surya.release_history WHERE digest = $1)`",
  "`SELECT EXISTS (SELECT 1 FROM surya.release_bundles WHERE digest = $1)`", DAST),
 ("R10 stored bundle not re-verified before materialize", "internal/release/materialize.go",
  "\tb, err := bundle.Open(s.Trusted, digest, content, keyID, sig)",
  "\tb, err := bundle.Decode(content)\n\t_, _ = keyID, sig", REL + "TamperedBundleNeverMaterializes"),
 ("R11 tool outside the endpoint allowlist materializes", "internal/release/materialize.go",
  "if srv := pack.Tools[name].Server; !env.Allows(srv) {", "if srv := pack.Tools[name].Server; false && !env.Allows(srv) {",
  REL + "EndpointAllowlistAndExpiry"),
 ("R12 allowlist is a raw string prefix", "internal/envmgr/env.go",
  "strings.HasPrefix(server, base+\"/\")", "strings.HasPrefix(server, base)",
  ENV + "AllowsIsPathBounded"),
 ("E1 prod may feed a non-prod environment", "internal/envmgr/manager.go",
  "\t\tif src.Kind == \"prod\" && e.Kind != \"prod\" {", "\t\tif false {", ENV + "ProdNeverFeedsNonProd"),
 ("E2 eval gate fed by a non-testing source", "internal/envmgr/manager.go",
  "\t\tif e.EvalRequired && src.Kind != \"testing\" {", "\t\tif false {", ENV + "ApplyRefusals"),
 ("E3 environment kind can change", "internal/envmgr/manager.go",
  "\t\treturn false, fmt.Errorf(\"%w: kind is immutable (%s)\", ErrInvalid, cur.Kind)",
  "\t\t_ = cur", ENV + "ApplyRefusals"),
 ("P1 self-approval (policy)", "policy/rego/surya/authz/authz.rego",
  "deny contains \"approver cannot approve their own promotion\" if {",
  "deny contains \"approver cannot approve their own promotion\" if {\n\tfalse", "make test-policy"),
 ("P2 repository binding without MFA (policy)", "policy/rego/surya/authz/authz.rego",
  "deny contains \"repository bindings require MFA (acr)\" if {",
  "deny contains \"repository bindings require MFA (acr)\" if {\n\tfalse", "make test-policy"),
 ("C1 global halt does not reach open runs", "internal/killswitch/enforcer.go",
  "\t\tfor _, r := range runs {\n\t\t\terrs = append(errs, e.HaltRun(ctx, r))\n\t\t}", "\t\t_ = runs",
  "go test -count=1 ./internal/killswitch/ -run Enforcer"),
 ("C2 delegation trusts any card key", "internal/mcpgw/a2a.go",
  "\tcard, err := trust.VerifyCard(raw)\n\tif err != nil {",
  "\tvar card map[string]any\n\terr = json.Unmarshal(raw, &card)\n\t_ = trust\n\tif err != nil {",
  PG + " go test -count=1 ./internal/mcpgw/ -run A2ADelegation"),
 ("C3 sandbox names not validated before cluster deletion", "internal/sandbox/kube.go",
  "\tif !ok || !dns1123.MatchString(name) || !dns1123.MatchString(k.Namespace) {", "\tif !ok {",
  "go test -count=1 ./internal/sandbox/ -run Kube"),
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
