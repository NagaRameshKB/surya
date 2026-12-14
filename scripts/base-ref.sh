#!/usr/bin/env bash
# Prints the commit a change is compared against by the regression-gate ratchets
# (docs/design/regression-gates.md): BASE_REF if set, else the merge base with the pull
# request's target branch (GITHUB_BASE_REF in CI), else with origin/main. Prints nothing when
# no base can be resolved (e.g. a shallow clone); callers then fail closed unless told otherwise.
set -euo pipefail
if [[ -n "${BASE_REF:-}" ]]; then git rev-parse --verify -q "$BASE_REF^{commit}" || true; exit 0; fi
target="origin/${GITHUB_BASE_REF:-main}"
git merge-base HEAD "$target" 2>/dev/null || true
