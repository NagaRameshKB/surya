# SURYA — single-command verification (Rule 24). All tools are pinned in scripts/tools.lock.
SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

BIN   := $(CURDIR)/.bin
BUILD := $(CURDIR)/build
GO_PKGS := ./...
CORE_PKGS := ./internal/...
# Hand-written Go (generated code under gen/ is excluded from formatting rules).
GO_SRC = $$(git ls-files --cached --others --exclude-standard '*.go' | grep -v '^gen/')
# Put the module's Go toolchain (go.mod `toolchain`) first so analysers see the same stdlib.
GOROOT_BIN := $(shell go env GOROOT)/bin
export PATH := $(BIN):$(GOROOT_BIN):$(PATH)
# Go vuln DB; point at a local mirror (file:///…) for air-gapped runs.
GOVULNDB ?= https://vuln.go.dev
TRIVY_FLAGS := --skip-version-check --disable-telemetry

PG := scripts/pg-test.sh

.PHONY: help tools fmt gen check-gen lint check-limits test-sdk test-sdk-int test-unit test-int test-policy test-rls test-tooling \
        sec-sast sec-secrets sec-vuln sec-dast sec-license sbom bench-killswitch verify-all clean \
        web-deps web-build check-web test-web test-chaos test-redteam test-sandbox check-deploy airgap-bundle \
        images sec-images sec-images-third-party scan-images check-updates check-pg-pq \
        check-tests coverage-floors eval-detection quickstart quickstart-demo quickstart-down quickstart-trust \
        test-quickstart test-compat-self test-compat-llm test-compat-mcp sec-vuln-compat test-soak

help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

tools: ## Install pinned, checksum-verified toolchain into .bin/
	@scripts/install-tools.sh

fmt: tools ## Format Go and Rego
	gofumpt -w $(GO_SRC)
	opa fmt -w policy/rego

gen: tools ## Regenerate Go code from contracts/proto
	buf generate

check-gen: tools ## Fail if generated code is stale
	@tmp=$$(mktemp -d); buf generate -o $$tmp; \
	  if ! diff -r $$tmp/gen gen >/dev/null; then echo "FAIL gen/ is stale: run make gen"; rm -rf $$tmp; exit 1; fi; \
	  rm -rf $$tmp; echo "ok   generated code up to date"

lint: tools check-limits check-gen ## gofumpt, vet, staticcheck, buf lint/breaking, opa fmt/check, regal
	@test -z "$$(gofumpt -l $(GO_SRC))" || { gofumpt -l $(GO_SRC); echo "run make fmt"; exit 1; }
	go vet $(GO_PKGS)
	staticcheck $(GO_PKGS)
	go vet -tags=rls,integration,dast,bench,web,chaos,redteam,sandbox,quickstart,compat,soak ./test/...
	buf lint
	@scripts/buf-breaking.sh
	opa fmt --fail -l policy/rego
	opa check --strict policy/rego
	regal lint --format compact policy/rego
	actionlint .github/workflows/*.yml
	@echo "lint: ok"

check-limits: ## CLAUDE.md < 200 lines, AGENTS.md symlink, source files < 300 lines
	@scripts/check-limits.sh

test-unit: ## Go unit tests (real PostgreSQL via scripts/pg-test.sh) + >=85% coverage gate + per-package floors
	@mkdir -p $(BUILD)
	$(PG) go test -race -count=1 -coverprofile=$(BUILD)/cover.out -covermode=atomic $(CORE_PKGS) ./contracts/... ./cmd/...
	@scripts/coverage-gate.sh $(BUILD)/cover.out 85
	@scripts/coverage-packages.sh $(BUILD)/cover.out

coverage-floors: ## Raise per-package coverage floors from the last make test-unit (never lowers one)
	@scripts/coverage-packages.sh --update $(BUILD)/cover.out

check-tests: ## Regression gates: component -> suite registry, Rego test files, ratchets vs the base branch
	@scripts/check-components.sh
	@scripts/check-ratchets.sh

test-int: ## Integration suites (real PostgreSQL, in-process OIDC issuer, OPA)
	@scripts/suite.sh test-int M1 test/integration $(PG) go test -race -tags=integration -count=1 ./test/integration/...
	$(PG) scripts/check-runbook-sql.sh

test-rls: ## PostgreSQL Row-Level Security proofs as non-superuser app role
	@scripts/suite.sh test-rls M1 test/rls $(PG) go test -race -tags=rls -count=1 ./test/rls/...

test-policy: tools ## OPA/Rego tests with 100% coverage gate
	@mkdir -p $(BUILD)
	opa test policy/rego policy/data -v
	@opa test policy/rego policy/data --coverage --format=json > $(BUILD)/rego-coverage.json
	@cov=$$(jq '.coverage' $(BUILD)/rego-coverage.json); \
	  if [[ "$$cov" != "100" ]]; then echo "FAIL rego coverage $$cov% (< 100%)"; exit 1; fi; \
	  echo "ok   rego coverage $$cov%"

# Python client packages (docs/design/client-adapters.md): locked with uv, linted with ruff, unit
# tests with the coverage floor each package commits in its pyproject.toml.
SDK_PY := sdk/python/surya-sdk sdk/python/surya-langgraph
UV := $(CURDIR)/.bin/uv
QS := $(CURDIR)/deploy/quickstart/quickstart.sh
test-sdk: tools ## Python client packages: uv lock up to date, ruff lint + format, pytest with the committed coverage floor
	@for p in $(SDK_PY); do \
	  echo "== $$p"; \
	  (cd $$p && $(UV) lock --check && $(UV) run --locked ruff check . && $(UV) run --locked ruff format --check . \
	    && $(UV) run --locked pytest -q --cov) || exit 1; \
	done
	@echo "== test/sdk (lint)"; cd sdk/python/surya-langgraph && $(UV) run --locked ruff check $(CURDIR)/test/sdk \
	  && $(UV) run --locked ruff format --check $(CURDIR)/test/sdk

# The gateways run post_quantum_tls: required, so this needs a Python on OpenSSL 3.5 or later:
# uv's managed builds are (the system Python of Ubuntu 24.04 is not), in a venv of its own.
test-sdk-int: tools ## surya-sdk + surya-langgraph against a running quick start (make quickstart first; Docker)
	@cd sdk/python/surya-langgraph && \
	  SURYA_TOKEN="$$($(QS) token agent)" SURYA_TEST_APPROVER_TOKEN="$$($(QS) token approver)" \
	  SURYA_TEST_ADMIN_TOKEN="$$($(QS) token admin)" SURYA_TEST_LAUNCH_TOKEN="$$($(QS) token --launch approver)" \
	  UV_PROJECT_ENVIRONMENT=$(CURDIR)/build/sdk-int-venv $(UV) run --locked --managed-python --python 3.13 pytest -p no:cacheprovider -o addopts= \
	    -W ignore::DeprecationWarning --rootdir $(CURDIR)/test/sdk -v $(CURDIR)/test/sdk

test-tooling: tools ## Tests for hooks, Action pinning, suite runner, tools.lock
	@scripts/test-tooling.sh

sec-sast: tools ## gosec SAST + Trivy misconfiguration scan
	gosec -quiet -exclude-generated -fmt text $(GO_PKGS)
	trivy fs $(TRIVY_FLAGS) --quiet --scanners misconfig --severity HIGH,CRITICAL --exit-code 1 .

sec-secrets: tools ## gitleaks over working tree and full git history
	gitleaks dir --no-banner --redact -c .gitleaks.toml .
	gitleaks git --no-banner --redact -c .gitleaks.toml .

sec-vuln: tools ## govulncheck + Trivy dependency CVE scan (zero critical/high)
	govulncheck -db $(GOVULNDB) $(GO_PKGS)
	trivy fs $(TRIVY_FLAGS) --quiet --scanners vuln --severity HIGH,CRITICAL --exit-code 1 --skip-dirs $(COMPAT_SERVERS_SRC) .

# Third-party servers that only the nightly compatibility suite runs. They never ship, so they
# are outside the SBOM and the licence gate, and their CVEs do not block a pull request.
COMPAT_SERVERS_SRC := test/compat/servers
sec-vuln-compat: tools ## Fixable HIGH/CRITICAL CVEs in the compatibility suite's servers (daily scan)
	trivy fs $(TRIVY_FLAGS) --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 $(COMPAT_SERVERS_SRC)

sec-dast: ## DAST: attack harness against the running gateway API (real TCP, OIDC, PostgreSQL)
	@scripts/suite.sh sec-dast M2 test/dast $(PG) go test -race -tags=dast -count=1 ./test/dast/...

bench-killswitch: ## Kill-switch SLA: 20 processes, 3,000 bound contexts, telemetry load; p99 < 100 ms
	@scripts/suite.sh bench-killswitch M4 test/bench go test -tags=bench -count=1 -v -run TestKillSwitchLatency ./test/bench/...

sbom: tools ## CycloneDX + SPDX SBOMs into build/sbom/
	@mkdir -p $(BUILD)/sbom
	@# syft reads Go licenses from the module cache: fetch every module in the graph first, or
	@# modules not compiled on this platform show as NOASSERTION and the gate (rightly) fails.
	go mod download all
	SYFT_CHECK_FOR_APP_UPDATE=false SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true syft scan dir:. -q \
	  --exclude './.bin/**' --exclude './build/**' --exclude './web/node_modules/**' --exclude './sdk/python/*/.venv/**' --exclude './$(COMPAT_SERVERS_SRC)/**' \
	  -o cyclonedx-json=$(BUILD)/sbom/repo.cdx.json -o spdx-json=$(BUILD)/sbom/repo.spdx.json
	cyclonedx-gomod mod -licenses -json -output $(BUILD)/sbom/go-mod.cdx.json .
	@echo "sbom: $$(jq '.components | length' $(BUILD)/sbom/repo.cdx.json) components -> $(BUILD)/sbom/"

sec-license: tools sbom ## Permissive license gate (deny-by-default, OPA)
	@scripts/license-audit.sh

web-deps: ## Install the console's locked npm dependencies (web/package-lock.json)
	cd web && npm ci --no-audit --no-fund --ignore-scripts

web-build: web-deps ## Typecheck and build the console into web/dist (embedded by surya-agentgw)
	cd web && npm run -s build

check-web: web-build ## Fail if the committed web/dist does not match a fresh build of web/src
	@if [ -n "$$(git status --porcelain -- web/dist)" ]; then git status --short -- web/dist; \
	  echo "FAIL web/dist is stale: commit the output of make web-build"; exit 1; fi; echo "ok   web/dist matches web/src"

test-web: web-deps ## Console logic tests (node:test) + browser e2e in Chromium against a real agentgw
	cd web && npm test && npm run -s typecheck
	@scripts/suite.sh test-web M6 test/web $(PG) go test -tags=web -count=1 ./test/web/...

test-chaos: ## Dependency outages (NATS, PostgreSQL, Temporal, IdP) fail closed against a running agentgw
	@scripts/suite.sh test-chaos M6 test/chaos $(PG) go test -race -tags=chaos -count=1 ./test/chaos/...

test-sandbox: tools ## Sandbox suite on a throw-away kind cluster: gVisor RuntimeClass, Cilium policy, reaper (Docker; CI job)
	@scripts/suite.sh test-sandbox M6 test/sandbox scripts/sandbox-kind.sh

test-redteam: ## Every red-team corpus probe through a real AgentRun: caught, never a gated tool call
	@scripts/suite.sh test-redteam M6 test/redteam go test -race -tags=redteam -count=1 -v -run TestRedTeamCorpusThroughAgentRuns ./test/redteam/...

test-compat-self: ## The compatibility suite checks itself: stand-in model, spending guard, manifests (no keys, no network)
	@scripts/suite.sh test-compat-self M6 test/compat $(PG) go test -race -tags=compat -count=1 -run 'TestSelfCheck|TestSpendingGuard|TestManifests' ./test/compat/

test-compat-llm: ## Real model providers through surya-gw; needs OPENAI_API_KEY, GEMINI_API_KEY, ANTHROPIC_API_KEY (nightly; costs money)
	@scripts/suite.sh test-compat-llm M6 test/compat $(PG) go test -tags=compat -count=1 -v -timeout 40m -run TestProviders ./test/compat/

test-compat-mcp: ## Third-party MCP servers through surya-agentgw; COMPAT_SERVERS=<dir from scripts/compat-servers.sh> (nightly)
	@scripts/suite.sh test-compat-mcp M6 test/compat $(PG) go test -tags=compat -count=1 -v -timeout 20m -run TestMCPServers ./test/compat/

eval-detection: ## Sentinel detection eval: catch rate + false positives, detectors vs + behaviour baselines
	@mkdir -p $(BUILD)
	SURYA_DETECTION_REPORT=$(BUILD)/detection-report.md go test -count=1 -v \
		-run 'TestDetectionReport|TestDetectionFloors|TestBaselineNeverLosesADetection|TestLookAlikesAreTheOnlyFalsePositives|TestDetectionLongExternalRuns' ./internal/sentinel/deteval/
	@echo "report: $(BUILD)/detection-report.md"

check-deploy: tools ## Helm lint + render + kubeconform (strict), compose config; shipped configs load (go test)
	helm lint --strict deploy/helm/surya
	@mkdir -p $(BUILD)
	helm template surya deploy/helm/surya --kube-version 1.31.0 > $(BUILD)/helm-rendered.yaml
	kubeconform -strict -summary -kubernetes-version 1.31.0 $(BUILD)/helm-rendered.yaml
	POSTGRES_PASSWORD=x TEMPORAL_DB_PASSWORD=x SURYA_ADMIN_DSN=x SURYA_DB_DSN=x SURYA_HALT_SEED=x SURYA_KEK=x SURYA_CACHE_KEY=x \
	  docker compose -f deploy/compose/compose.yaml config -q
	POSTGRES_PASSWORD=x TEMPORAL_DB_PASSWORD=x SURYA_ADMIN_DSN=x SURYA_DB_DSN=x SURYA_HALT_SEED=x SURYA_KEK=x SURYA_CACHE_KEY=x \
	  SURYA_A2A_CARD_KEY=x docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.quickstart.yaml config -q
	SURYA_HELM_RENDERED=$(abspath $(BUILD))/helm-rendered.yaml go test -count=1 \
	  -run 'TestDeployConfigsLoad|TestHelmValuesConfigsLoad|TestShippedTrustKeysArePlaceholders|TestShippedGatewayConfigsTrustPromptKeys|TestCompose|TestHelmRenderedGatewaysStart|TestHelmRenderedScales|TestQuickstart' ./internal/agentgw/
	@echo "check-deploy: ok"

quickstart: ## DEVELOPMENT ONLY: SURYA on this machine with Dex, a mock model and the demo pack (docs/runbooks/quickstart.md)
	deploy/quickstart/quickstart.sh up

quickstart-demo: ## The scripted walkthrough against the quick start (AUTO=1: approve through the API)
	deploy/quickstart/quickstart.sh demo $(if $(AUTO),--auto)

quickstart-down: ## Stop the quick start and delete its volumes and every generated key, certificate and password
	deploy/quickstart/quickstart.sh down

quickstart-trust: ## Optional: trust the quick start's name-constrained development CA (sudo)
	deploy/quickstart/quickstart.sh trust

test-quickstart: ## Quick start end to end: up within 10 minutes, walkthrough, Dex and model outages, down (Docker; CI)
	@budget=$${QUICKSTART_BUDGET_SECONDS:-600}; rc=0; start=$$(date +%s); \
	  deploy/quickstart/quickstart.sh up || rc=1; took=$$(( $$(date +%s) - start )); \
	  (( took <= budget )) || { echo "FAIL quick start took $${took}s (budget $${budget}s)"; rc=1; }; \
	  (( rc != 0 )) || go test -tags=quickstart -count=1 -v ./test/quickstart/... || rc=1; \
	  (( rc != 0 )) || $(MAKE) --no-print-directory test-sdk-int || rc=1; \
	  (( rc == 0 )) || deploy/quickstart/quickstart.sh compose logs --no-color --tail 80 || true; \
	  deploy/quickstart/quickstart.sh down; exit $$rc

HOURS ?= 2
test-soak: ## OSS-05 soak: quick start with 3 replicas per gateway, load + faults for HOURS (default 2), checks (Docker, root; EC2 via soak.yml)
	@test/soak/soak.sh $(HOURS)h $(BUILD)/soak/report.json

airgap-bundle: tools ## Offline install bundle into OUT=<dir> (see docs/runbooks/airgap.md)
	deploy/airgap/bundle.sh $(OUT) $(BUNDLE_FLAGS)

IMAGE_PREFIX ?= localhost/surya
images: ## Build the first-party images locally, surya-demo included (needs a Docker daemon; CI and release)
	for b in surya surya-gw surya-agentgw surya-demo; do \
	  docker build --build-arg BIN=$$b -t $(IMAGE_PREFIX)/$$b:local . || exit 1; done

sec-images: images tools ## Fixable HIGH/CRITICAL CVEs or a refused licence in SURYA's own images fail (CI gate)
	@$(MAKE) --no-print-directory scan-images SCAN_IMAGES="$(IMAGE_PREFIX)/surya:local $(IMAGE_PREFIX)/surya-gw:local $(IMAGE_PREFIX)/surya-agentgw:local $(IMAGE_PREFIX)/surya-demo:local"
	@go mod download all && for b in surya surya-gw surya-agentgw; do \
	  scripts/image-sbom.sh docker:$(IMAGE_PREFIX)/$$b:local $(BUILD)/sbom/image-$$b.cdx.json || exit 1; done

check-pg-pq: ## Shipped PostgreSQL image + compose command negotiate hybrid PQ TLS, checksums on (Docker; CI)
	@scripts/check-pg-pq.sh

sec-images-third-party: tools ## Same scan over the pinned third-party images, the quick start's Dex too (daily scan; Dependabot bumps)
	@$(MAKE) --no-print-directory scan-images SCAN_IMAGES="$$(deploy/airgap/third-party-images.sh; deploy/airgap/third-party-images.sh deploy/compose/compose.quickstart.yaml)"

# $(strip) folds the newline-separated lists third-party-images.sh prints onto one line; without
# it the shell loop breaks ("syntax error: unexpected end of file") and no image is scanned.
scan-images:
	@fail=0; for r in $(strip $(SCAN_IMAGES)) ; do \
	  echo "== $$r"; $(BIN)/trivy image --skip-version-check --quiet --severity HIGH,CRITICAL \
	    --ignore-unfixed --exit-code 1 "$$r" || fail=1; \
	done; exit $$fail

check-updates: ## Report Go toolchain and scripts/tools.lock versions behind upstream (network)
	scripts/check-updates.sh

verify-all: lint check-tests check-web test-sdk check-deploy test-web test-unit test-int test-rls test-policy test-tooling sec-sast sec-secrets sec-vuln sec-license sec-dast test-chaos test-redteam test-compat-self eval-detection bench-killswitch ## Everything CI runs
	@echo "verify-all: PASS"

clean: ## Remove build outputs
	rm -rf $(BUILD)
