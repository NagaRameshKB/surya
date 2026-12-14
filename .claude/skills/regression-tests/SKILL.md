---
name: regression-tests
description: Use whenever you add or change code, a package, a module, a binary or gateway, a compose service, a Rego policy, an MCP tool or route, or a sentinel detector in SURYA. Writes the regression, chaos, DAST, red-team and eval tests that go with it, before the work is called done.
---

# Tests ship with the change (docs/design/regression-gates.md)

Default behaviour in this repo: every change to behaviour comes with the tests that would catch
its regression, written in the same session, before you report the work done. CI
(`make check-tests`, `make test-unit`) and the Stop hook (`.claude/hooks/stop-regression-gate.sh`)
refuse the work otherwise. Don't wait for them: plan the tests with the change.

## 1. Decide what you are adding, then do every matching row

| You add or change | You also write |
|---|---|
| Any Go behaviour | A unit test that fails without the change (run it against the old code once to prove it) |
| A new Go package | Tests to >= 85% for that package, then `make test-unit && make coverage-floors` and commit `scripts/coverage-floors.txt` |
| A new `internal/<module>` | An entry in `test/components.json` naming at least one real test in an out-of-unit suite (`test/integration`, `rls`, `dast`, `chaos`, `redteam`, `web`, `bench`). Write that test if none exists |
| A new runtime dependency (compose service, external system such as an IdP or a queue) | A chaos test in `test/chaos` that takes it away and proves the security paths fail closed: no action without audit, no success reported that did not happen, no internals leaked, recovery when it returns. Register it under `dependencies` |
| A new binary / gateway service | Chaos tests (each dependency it uses goes down) **and** DAST attacks in `test/dast` (unauthenticated, forged token, cross-tenant, input abuse). Register under `binaries` |
| A new HTTP route, MCP tool surface or A2A capability | A DAST attack on it. If it can act (write/destructive), a red-team probe in `internal/release/eval/corpus.json` |
| A new tenant table | `ENABLE` + `FORCE` RLS (the catalog test checks) and an isolation test in `test/rls` |
| A Rego policy or rule | `<name>_test.rego` beside it, 100% coverage (`make test-policy`) |
| A sentinel detector or scoring change | Detection-eval cases (caught + benign) in the deteval corpus; floors must still hold |
| A bug fix | A test that reproduces the bug first, then the fix |

## 2. Rules

- Never delete or weaken a test, probe, floor or gate to get green. A gap in
  `test/components.json` may be closed, never added.
- Name the exact test functions in `test/components.json`; the checker greps for them.
- If no test is possible, the commit message (or PR description) says
  `Regression-Test: none - <reason>`, and you tell the user why in your reply.
- Removing a suite test on purpose needs `Tests-Removed: <reason>`.

## 3. Before you say done

```
make check-tests                 # registry + ratchets (seconds)
make test-unit                   # coverage: global 85% + per-package floors
make test-chaos / sec-dast / test-redteam / test-policy   # whichever suites you touched
```

In your reply, list the tests you added and which suite each one is in.
