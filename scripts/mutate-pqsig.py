#!/usr/bin/env python3
# Hybrid signatures (issues 9, 10) falsification: applies one known-bad change at a time, runs the
# test that should catch it, restores the file, and reports CAUGHT/SURVIVED.
# Usage: scripts/mutate-pqsig.py [ID...]. Never run it concurrently with other tests: it edits sources.
import os, subprocess, sys
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PG = R + "/scripts/pg-test.sh"
SG = "go test -count=1 ./internal/registry/signing/ -run "
muts = [
 ("V1 hybrid accepts either half (OR)", "internal/registry/signing/keys.go",
  "\treturn edOK && mlOK\n", "\treturn edOK || mlOK\n", SG + "HybridRequiresBothHalves"),
 ("V2 hybrid skips ML-DSA", "internal/registry/signing/keys.go",
  "\treturn edOK && mlOK\n", "\treturn edOK || (mlOK && !mlOK)\n", SG + "HybridRequiresBothHalves"),
 ("V3 no algorithm domain separation", "internal/registry/signing/signing.go",
  "\tif alg != Ed25519 {\n\t\tsuffix", "\tif alg != Ed25519 && false {\n\t\tsuffix", SG + "NoCrossAlgorithmReuse"),
 ("V4 hybrid size not checked", "internal/registry/signing/keys.go",
  "\tif len(sig) != HybridSignatureSize {\n\t\treturn false", "\tif false {\n\t\treturn false",
  SG + "SignatureLengthIsExact"),
 ("V5 Ed25519 key accepts hybrid-length signatures", "internal/registry/signing/keys.go",
  "\t\treturn len(sig) == ed25519.SignatureSize && ed25519.Verify(p.ed, msg, sig)",
  "\t\treturn len(sig) >= ed25519.SignatureSize && ed25519.Verify(p.ed, msg, sig[:ed25519.SignatureSize])",
  SG + "SignatureLengthIsExact"),
 ("P1 unknown algorithm prefix read as Ed25519", "internal/registry/signing/keys.go",
  "\tcase alg == Ed25519 && len(raw) == ed25519.PublicKeySize:", "\tcase len(raw) == ed25519.PublicKeySize:", SG + "ParseKeys"),
 ("P2 Equal ignores algorithm", "internal/registry/signing/keys.go",
  "\tif p.Alg() != o.Alg() || !p.ed.Equal(o.ed) {", "\tif !p.ed.Equal(o.ed) {", SG + "KeyringDecidesAlgorithm"),
 ("P3 zero public key verifies", "internal/registry/signing/keys.go",
  "\tif len(p.ed) != ed25519.PublicKeySize {\n\t\treturn false\n\t}\n", "", SG + "ParseKeys"),
 ("K1 halt controller drops the ML-DSA half", "internal/killswitch/controller.go",
  "Signature: c.cfg.Key.Sign(kind, payload),", "Signature: c.cfg.Key.Sign(kind, payload)[:64],",
  "go test -count=1 ./internal/killswitch/..."),
 ("K2 halt seed not matched to keyring", "internal/agentgw/halts.go",
  "\tif !key.Public().Equal(d.Plane.Keys[ks.SigningKeyID]) {", "\tif !key.Public().Equal(d.Plane.Keys[ks.SigningKeyID]) && false {",
  PG + " go test -count=1 ./internal/agentgw/ -run Build"),
 ("R1 release check ignores key mismatch", "internal/release/service.go",
  "!pub.Equal(k)", "pub.Equal(k) && false", PG + " go test -count=1 ./internal/release/ -run CheckRefuses"),
 ("R2 bundles signed with a different algorithm", "internal/release/bundle/bundle.go",
  "\treturn k.Sign(SignKind, []byte(digest))", "\treturn k.Sign(SignKind+\"x\", []byte(digest))",
  PG + " go test -count=1 ./internal/release/"),
 ("M1 database keeps the 64-byte constraint", "migrations/0010_hybrid_signatures.sql",
  "release_bundles_signature_check CHECK (length(signature) IN (64, 3373))", "release_bundles_signature_check CHECK (length(signature) = 64)",
  PG + " go test -count=1 ./internal/release/"),
 ("M2 registries keep the 64-byte constraint", "migrations/0010_hybrid_signatures.sql",
  "tool_registry_signature_check CHECK (length(signature) IN (64, 3373))", "tool_registry_signature_check CHECK (length(signature) = 64)",
  PG + " go test -count=1 ./internal/release/"),
 ("C1 keys generate defaults to Ed25519", "cmd/surya/keys.go",
  "alg := fs.String(\"alg\", string(signing.HybridMLDSA65),", "alg := fs.String(\"alg\", string(signing.Ed25519),",
  "go test -count=1 ./cmd/surya/ -run Keys"),
 ("S1 schema refuses hybrid halt keys", "contracts/jsonschema/agentgwconfig.v1.json",
  "|ed25519\\\\+mldsa65:[A-Za-z0-9+/]+={0,2})$", ")$", "go test -count=1 ./internal/agentgw/ -run Parse"),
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
    out = r.stdout + r.stderr
    build = "[build failed]" in out or "setup failed" in out
    first = next((l.strip() for l in out.splitlines() if "_test.go:" in l or l.startswith("FAIL") or "error" in l.lower()), "")
    print(f"{'CAUGHT ' if ok else 'SURVIVED'}{' (BUILD FAILURE: rewrite)' if build else ''} {name}  [{cmd.replace(PG+' ', '')}]  -> {first[:150]}", flush=True)
print(f"{caught}/{run} mutations caught")
sys.exit(0 if caught == run else 1)
