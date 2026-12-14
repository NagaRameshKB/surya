## What and why

<!-- One paragraph: the behaviour that changes and the reason. Link the design doc for new work
outside the milestone specs (docs/design/). -->

## Regression tests

<!-- `make check-tests` fails a PR that changes product code without changing a test. If no
test is possible, replace the placeholder below with the reason (it is read by CI). -->
Regression-Test: <reason, only if this PR changes code without a test>

- [ ] A test that fails without this change and passes with it (name it here):
- [ ] New package: >= 85% coverage and its floor committed (`make test-unit && make coverage-floors`)
- [ ] New `internal/` module, `cmd/` binary or third-party service: entry in `test/components.json`
      naming real tests (chaos for a dependency; chaos + DAST for a gateway service)
- [ ] New MCP tool, gateway route or A2A surface: DAST attack and, if it can act, a red-team probe
      in `internal/release/eval/corpus.json`
- [ ] New or changed Rego: `_test.rego` beside it, 100% coverage (`make test-policy`)
- [ ] New detector or sentinel change: detection eval cases added, floors still met
- [ ] No gate, floor, corpus case or suite test removed or loosened (or `Tests-Removed: <reason>`)

## Verification

<!-- Commands you ran and their result. `make verify-all` runs everything CI runs except
sec-images and check-pg-pq. -->

## Docs

- [ ] `docs/STATUS.md` updated; `CLAUDE.md` updated if a map, boundary or command changed
