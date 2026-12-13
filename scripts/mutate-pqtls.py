#!/usr/bin/env python3
# Post-quantum TLS (issues 8, 11) falsification: applies one known-bad change at a time, runs the
# test that should catch it, restores the file, and reports CAUGHT/SURVIVED.
# Usage: scripts/mutate-pqtls.py [ID...]. Never run it concurrently with other tests: it edits sources.
import os, subprocess, sys
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PG = R + "/scripts/pg-test.sh"
TP = PG + " go test -count=1 ./internal/tlspolicy/ -run "
muts = [
 ("L1 TLS 1.2 still allowed", "internal/tlspolicy/policy.go",
  "\tc.MinVersion = tls.VersionTLS13\n", "\tc.MinVersion = tls.VersionTLS12\n", TP + "Handshakes"),
 ("L2 required keeps classical groups", "internal/tlspolicy/policy.go",
  "\tif m != Preferred {\n", "\tif m != Preferred && false {\n", TP + "Handshakes"),
 ("L3 unknown mode accepted as preferred", "internal/tlspolicy/policy.go",
  "\tcase \"\", Preferred:\n", "\tcase \"\", Preferred, \"off\", \"none\", \"tls12\":\n", TP + "Parse"),
 ("L4 remote host counted as local", "internal/tlspolicy/policy.go",
  "\treturn ip != nil && ip.IsLoopback()", "\treturn ip != nil && (ip.IsLoopback() || ip.IsPrivate())", TP + "IsLocal"),
 ("L5 Apply mutates its input", "internal/tlspolicy/policy.go",
  "\t\tc = base.Clone()\n", "\t\tc = base\n", TP + "ApplyKeepsTrust"),
 ("H1 plaintext http allowed under required", "internal/tlspolicy/transport.go",
  "\t\tif r.URL.Scheme == \"http\" && !m.PlaintextAllowed(r.URL.Hostname()) {",
  "\t\tif r.URL.Scheme == \"ftp\" && !m.PlaintextAllowed(r.URL.Hostname()) {", TP + "HardenTransport"),
 ("H2 outbound transport not hardened", "internal/tlspolicy/transport.go",
  "\tt.TLSClientConfig = m.Apply(t.TLSClientConfig)\n", "", TP + "HardenTransport"),
 ("P1 plaintext postgres kept under required", "internal/tlspolicy/pg.go",
  "\t\t} else if !m.PlaintextAllowed(f.Host) {", "\t\t} else if false {", TP + "ApplyPG"),
 ("P2 postgres TLS left at defaults", "internal/tlspolicy/pg.go",
  "\t\t\tf.TLSConfig = m.Apply(f.TLSConfig)\n", "\t\t\t_ = m.Apply\n", TP + "'ApplyPG|PostgresLink'"),
 ("S1 server listener without policy", "internal/llmgw/gwconfig/build.go",
  "\t\tTLSConfig: mode.Apply(nil), // TLS 1.3 only; used when a tls block is configured\n", "",
  PG + " go test -count=1 ./internal/llmgw/gwconfig/ -run Build"),
 ("S2 plaintext listener allowed under required", "internal/tlspolicy/wire.go",
  "\tif !m.PlaintextAllowed(host) {\n\t\treturn fmt.Errorf(\"tlspolicy: listen", "\tif !m.PlaintextAllowed(host) && host == \"\" {\n\t\treturn fmt.Errorf(\"tlspolicy: listen",
  TP + "CheckListener"),
 ("S3 gateway skips the listener check", "cmd/surya-gw/main.go",
  "\tif err := mode.CheckListener(cfg.Listen, cfg.TLS != nil); err != nil {\n\t\treturn err\n\t}\n", "",
  "go test -count=1 ./cmd/surya-gw/"),
 ("N1 nats plaintext allowed under required", "internal/killswitch/plane/tls.go",
  "\t\tcase !mode.PlaintextAllowed(u.Hostname()):", "\t\tcase false && !mode.PlaintextAllowed(u.Hostname()):",
  "go test -count=1 ./internal/killswitch/plane/ -run NATS"),
 ("N2 nats ignores required mode", "internal/killswitch/plane/tls.go",
  "nats.Secure(mode.Apply(nil))", "nats.Secure(tlspolicy.Preferred.Apply(nil))",
  "go test -count=1 ./internal/killswitch/plane/ -run NATS"),
 ("T1 temporal plaintext allowed under required", "cmd/surya-agentgw/temporal.go",
  "\tif !mode.PlaintextAllowed(host) {", "\tif !mode.PlaintextAllowed(host) && host == \"\" {", "go test -count=1 ./cmd/surya-agentgw/ -run Temporal"),
 ("J1 HMAC token algorithm accepted", "internal/authn/verifier.go",
  "\t\tif !slices.Contains(SupportedAlgs, a) {", "\t\tif a != \"HS256\" && a != \"none\" && !slices.Contains(SupportedAlgs, a) {",
  "go test -count=1 ./internal/authn/ -run ConfiguredAlgorithms"),
 ("J2 configured algorithms ignored", "internal/authn/verifier.go",
  "SupportedSigningAlgs: algs,", "SupportedSigningAlgs: append(algs[:0:0], AllowedAlgs...),",
  "go test -count=1 ./internal/authn/ -run ConfiguredAlgorithms"),
 ("J3 schema accepts HS256", "contracts/jsonschema/gatewayconfig.v1.json",
  "\"items\": {\"enum\": [\"RS256\",", "\"items\": {\"enum\": [\"HS256\", \"none\", \"RS256\",",
  PG + " go test -count=1 ./internal/llmgw/gwconfig/ -run Config"),
 ("C1 tls check reports classical as post-quantum", "internal/tlspolicy/probe.go",
  "func (r Result) Hybrid() bool { return slices.Contains(HybridGroups, r.Group) }",
  "func (r Result) Hybrid() bool { return r.Version == tls.VersionTLS13 || slices.Contains(HybridGroups, r.Group) }", "go test -count=1 ./cmd/surya/ -run TLSCheck"),
 ("C2 probe accepts postgres without TLS", "internal/tlspolicy/probe.go",
  "\tif b[0] != 'S' {", "\tif b[0] != 'S' && b[0] != 'N' {", TP + "ProbePostgres"),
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
