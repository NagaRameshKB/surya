# SURYA — single-command verification (Rule 24). All tools are pinned in scripts/tools.lock.
SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

BIN   := $(CURDIR)/.bin
BUILD := $(CURDIR)/build
GO_PKGS := ./...
CORE_PKGS := ./internal/...
export PATH := $(BIN):$(PATH)
# Go vuln DB; point at a local mirror (file:///…) for air-gapped runs.
GOVULNDB ?= https://vuln.go.dev
TRIVY_FLAGS := --skip-version-check --disable-telemetry

.PHONY: help tools fmt lint check-limits test-unit test-int test-policy test-rls test-tooling \
        sec-sast sec-secrets sec-vuln sec-dast sec-license sbom verify-all clean

help: ## List targets
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

tools: ## Install pinned, checksum-verified toolchain into .bin/
	@scripts/install-tools.sh

fmt: tools ## Format Go and Rego
	gofumpt -w $$(git ls-files '*.go')
	opa fmt -w policy/rego

lint: tools check-limits ## gofumpt, go vet, staticcheck, opa fmt/check, regal
	@test -z "$$(gofumpt -l $$(git ls-files '*.go'))" || { gofumpt -l $$(git ls-files '*.go'); echo "run make fmt"; exit 1; }
	go vet $(GO_PKGS)
	staticcheck $(GO_PKGS)
	opa fmt --fail -l policy/rego
	opa check --strict policy/rego
	regal lint --format compact policy/rego
	@echo "lint: ok"

check-limits: ## CLAUDE.md < 200 lines, AGENTS.md symlink, source files < 300 lines
	@scripts/check-limits.sh

test-unit: ## Go unit tests + >=85% coverage gate on core packages
	@mkdir -p $(BUILD)
	go test -race -count=1 -coverprofile=$(BUILD)/cover.out -covermode=atomic $(CORE_PKGS)
	@scripts/coverage-gate.sh $(BUILD)/cover.out 85

test-int: ## Integration suites (testcontainers-go)
	@scripts/suite.sh test-int M1 test/integration go test -tags=integration -count=1 ./test/integration/...

test-rls: ## PostgreSQL Row-Level Security proofs as non-superuser app role
	@scripts/suite.sh test-rls M1 test/rls go test -tags=rls -count=1 ./test/rls/...

test-policy: tools ## OPA/Rego tests with 100% coverage gate
	@mkdir -p $(BUILD)
	opa test policy/rego policy/data -v
	@opa test policy/rego policy/data --coverage --format=json > $(BUILD)/rego-coverage.json
	@cov=$$(jq '.coverage' $(BUILD)/rego-coverage.json); \
	  if [[ "$$cov" != "100" ]]; then echo "FAIL rego coverage $$cov% (< 100%)"; exit 1; fi; \
	  echo "ok   rego coverage $$cov%"

test-tooling: tools ## Tests for hooks, Action pinning, suite runner, tools.lock
	@scripts/test-tooling.sh

sec-sast: tools ## gosec SAST + Trivy misconfiguration scan
	gosec -quiet -fmt text $(GO_PKGS)
	trivy fs $(TRIVY_FLAGS) --quiet --scanners misconfig --severity HIGH,CRITICAL --exit-code 1 .

sec-secrets: tools ## gitleaks over working tree and full git history
	gitleaks dir --no-banner --redact -c .gitleaks.toml .
	gitleaks git --no-banner --redact -c .gitleaks.toml .

sec-vuln: tools ## govulncheck + Trivy dependency CVE scan (zero critical/high)
	govulncheck -db $(GOVULNDB) $(GO_PKGS)
	trivy fs $(TRIVY_FLAGS) --quiet --scanners vuln --severity HIGH,CRITICAL --exit-code 1 .

sec-dast: ## OWASP ZAP / Nuclei against the running API
	@scripts/suite.sh sec-dast M1 test/dast echo "DAST harness lands with the first API in M1"

sbom: tools ## CycloneDX + SPDX SBOMs into build/sbom/
	@mkdir -p $(BUILD)/sbom
	SYFT_CHECK_FOR_APP_UPDATE=false SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true syft scan dir:. -q \
	  --exclude './.bin/**' --exclude './build/**' \
	  -o cyclonedx-json=$(BUILD)/sbom/repo.cdx.json -o spdx-json=$(BUILD)/sbom/repo.spdx.json
	cyclonedx-gomod mod -licenses -json -output $(BUILD)/sbom/go-mod.cdx.json .
	@echo "sbom: $$(jq '.components | length' $(BUILD)/sbom/repo.cdx.json) components -> $(BUILD)/sbom/"

sec-license: tools sbom ## Permissive license gate (deny-by-default, OPA)
	@scripts/license-audit.sh

verify-all: lint test-unit test-int test-rls test-policy test-tooling sec-sast sec-secrets sec-vuln sec-license sec-dast ## Everything CI runs
	@echo "verify-all: PASS"

clean: ## Remove build outputs
	rm -rf $(BUILD)
