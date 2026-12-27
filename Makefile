# Makefile for go-frost
# FROST threshold signature scheme implementation

# GO_BUILD_TAGS: extra build tags, space separated. TARGET_TAGS: a target's own tags (target-specific).
# Go honors only the last -tags flag, so both sets are joined into one comma-separated list.
GO_BUILD_TAGS ?=
TARGET_TAGS =
comma := ,
empty :=
space := $(empty) $(empty)
TAG_LIST = $(subst $(space),$(comma),$(strip $(TARGET_TAGS) $(filter-out $(TARGET_TAGS),$(GO_BUILD_TAGS))))
TAGS_FLAG = $(if $(TAG_LIST),$(space)-tags=$(TAG_LIST))

# Go parameters
GOCMD=go
GOBUILD=$(GOCMD) build$(TAGS_FLAG)
GOCLEAN=$(GOCMD) clean
GOTEST=$(GOCMD) test$(TAGS_FLAG)
GOGET=$(GOCMD) get
GOMOD=$(GOCMD) mod
GOFMT=$(GOCMD) fmt
GOVET=$(GOCMD) vet$(TAGS_FLAG)

# Binary names
BINARY_NAME=frost
BINARY_PATH=./cmd/frost
LIB_NAME=libfrost
LIB_PATH=./cmd/libfrost

# Library output directory
DIST_DIR=./dist

# Directories
PKG_DIR=./pkg/...
CMD_DIR=./cmd/...
TEST_DIR=./test/...

# Coverage
COVERAGE_DIR=./coverage
COVERAGE_PROFILE=$(COVERAGE_DIR)/coverage.out
COVERAGE_HTML=$(COVERAGE_DIR)/coverage.html

# Docker
DOCKER_IMAGE=go-frost
DOCKER_TAG=latest

# The build version is BUILD_VERSION so it never shadows `make release-alpha VERSION=...`.
BUILD_VERSION ?= $(shell cat VERSION 2>/dev/null || echo "dev")
GIT_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD_DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS = -s -w -X main.Version=$(BUILD_VERSION) -X main.GitCommit=$(GIT_COMMIT) -X main.BuildDate=$(BUILD_DATE)

.PHONY: all
all: test build build-lib

.PHONY: build
## build: Build the binary
build:
	@echo "Building..."
	@VERSION=$$(cat VERSION 2>/dev/null || echo "dev") && \
	$(GOBUILD) -ldflags="-X main.Version=$$VERSION" -o $(BINARY_NAME) $(BINARY_PATH)

.PHONY: build-release
## build-release: Build release binaries with version info
build-release:
	@echo "Building release binaries..."
	CGO_ENABLED=0 $(GOBUILD) -ldflags="$(LDFLAGS)" -o $(BINARY_NAME) $(BINARY_PATH)
	@echo "Built $(BINARY_NAME) version $(BUILD_VERSION)"

.PHONY: build-lib
## build-lib: Build both shared and static libraries
build-lib: build-lib-shared build-lib-static
	@echo "Libraries built in $(DIST_DIR)/"

.PHONY: build-lib-shared
## build-lib-shared: Build shared library (libfrost.so)
build-lib-shared:
	@echo "Building shared library..."
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=1 $(GOBUILD) -buildmode=c-shared -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/$(LIB_NAME).so $(LIB_PATH)
	@echo "Built $(DIST_DIR)/$(LIB_NAME).so"

.PHONY: build-lib-static
## build-lib-static: Build static library (libfrost.a)
build-lib-static:
	@echo "Building static library..."
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=1 $(GOBUILD) -buildmode=c-archive -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/$(LIB_NAME).a $(LIB_PATH)
	@echo "Built $(DIST_DIR)/$(LIB_NAME).a"

.PHONY: build-fips
## build-fips: Build CLI binary with FIPS 140 mode enabled (Go 1.24+)
build-fips:
	@echo "Building CLI binary with FIPS 140 mode..."
	@mkdir -p $(DIST_DIR)/fips
	GOFIPS140=latest CGO_ENABLED=0 $(GOBUILD) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/fips/$(BINARY_NAME)-fips $(BINARY_PATH)
	@echo "Built $(DIST_DIR)/fips/$(BINARY_NAME)-fips"

.PHONY: build-lib-fips
## build-lib-fips: Build libraries with FIPS 140 mode enabled (Go 1.24+)
build-lib-fips:
	@echo "Building libraries with FIPS 140 mode..."
	@mkdir -p $(DIST_DIR)/fips
	GOFIPS140=latest CGO_ENABLED=1 $(GOBUILD) -buildmode=c-shared -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/fips/$(LIB_NAME)-fips.so $(LIB_PATH)
	GOFIPS140=latest CGO_ENABLED=1 $(GOBUILD) -buildmode=c-archive -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/fips/$(LIB_NAME)-fips.a $(LIB_PATH)
	@echo "Built FIPS libraries in $(DIST_DIR)/fips/"

.PHONY: build-all-fips
## build-all-fips: Build both FIPS CLI binary and libraries
build-all-fips: build-fips build-lib-fips
	@echo "All FIPS builds complete in $(DIST_DIR)/fips/"

.PHONY: build-all
## build-all: Build CLI, libraries, FIPS binary, and FIPS libraries
build-all: build build-lib build-fips build-lib-fips
	@echo "All builds complete"

.PHONY: test
## test: Run all unit tests
# Same packages and timeout as the CI Unit Tests job.
test:
	@echo "Running unit tests..."
	@$(GOTEST) -v -race -timeout 5m $(PKG_DIR) $(CMD_DIR)

.PHONY: integration-test
## integration-test: Run the build-tagged integration suite (devops.md §4)
# Runs ./test/transport/ directly; nodes bind port 0, so concurrent runs cannot collide.
integration-test: TARGET_TAGS = integration
integration-test:
	@echo "Running integration tests..."
	@$(GOTEST) -race -timeout 300s ./test/transport/

.PHONY: test-transport
## test-transport: Run distributed network transport tests in Docker
test-transport:
	@echo "Building transport test Docker image..."
	docker build -t $(DOCKER_IMAGE)-transport:$(DOCKER_TAG) -f test/transport/Dockerfile .
	@echo "Running transport tests..."
	docker run --rm $(DOCKER_IMAGE)-transport:$(DOCKER_TAG)

.PHONY: coverage
## coverage: Generate coverage report
coverage:
	@echo "Generating coverage report..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -race -coverprofile=$(COVERAGE_PROFILE) -covermode=atomic $(PKG_DIR)
	$(GOCMD) tool cover -html=$(COVERAGE_PROFILE) -o $(COVERAGE_HTML)
	$(GOCMD) tool cover -func=$(COVERAGE_PROFILE)
	@echo ""
	@echo "========================================"
	@echo "Coverage report generated at $(COVERAGE_HTML)"
	@echo ""
	@TOTAL=$$($(GOCMD) tool cover -func=$(COVERAGE_PROFILE) | grep total | awk '{print $$3}'); \
	echo "TOTAL PROJECT COVERAGE: $$TOTAL"; \
	echo "========================================"

.PHONY: coverage-frost
## coverage-frost: Generate coverage for frost core package
coverage-frost:
	@echo "Generating coverage for pkg/frost..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -v -race -coverprofile=$(COVERAGE_DIR)/frost.out -covermode=atomic ./pkg/frost
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/frost.out

.PHONY: coverage-group
## coverage-group: Generate coverage for group package
coverage-group:
	@echo "Generating coverage for pkg/frost/group..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -v -race -coverprofile=$(COVERAGE_DIR)/group.out -covermode=atomic ./pkg/frost/group/...
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/group.out

.PHONY: coverage-ciphersuite
## coverage-ciphersuite: Generate coverage for ciphersuite package
coverage-ciphersuite:
	@echo "Generating coverage for pkg/frost/ciphersuite..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -v -race -coverprofile=$(COVERAGE_DIR)/ciphersuite.out -covermode=atomic ./pkg/frost/ciphersuite/...
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/ciphersuite.out

.PHONY: coverage-helpers
## coverage-helpers: Generate coverage for helpers package
coverage-helpers:
	@echo "Generating coverage for pkg/frost/helpers..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -v -race -coverprofile=$(COVERAGE_DIR)/helpers.out -covermode=atomic ./pkg/frost/helpers/...
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/helpers.out

.PHONY: coverage-signing
## coverage-signing: Generate coverage for signing package
coverage-signing:
	@echo "Generating coverage for pkg/frost/signing..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -v -race -coverprofile=$(COVERAGE_DIR)/signing.out -covermode=atomic ./pkg/frost/signing/...
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/signing.out

.PHONY: coverage-keygen
## coverage-keygen: Generate coverage for keygen package
coverage-keygen:
	@echo "Generating coverage for pkg/frost/keygen..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -v -race -coverprofile=$(COVERAGE_DIR)/keygen.out -covermode=atomic ./pkg/frost/keygen/...
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/keygen.out

.PHONY: coverage-service
## coverage-service: Generate coverage for service package
coverage-service:
	@echo "Generating coverage for pkg/frost/service..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -v -race -coverprofile=$(COVERAGE_DIR)/service.out -covermode=atomic ./pkg/frost/service/...
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/service.out

.PHONY: bench
## bench: Run all benchmarks
bench:
	@echo "Running benchmarks..."
	$(GOTEST) -bench=. -benchmem $(PKG_DIR)

# Same versions as the CI Lint and Security Scan jobs. CI names no staticcheck version.
ACTIONLINT_VERSION := v1.7.12
GOLANGCI_LINT_VERSION := v2.14.0
GOSEC_VERSION := v2.30.0
GOVULNCHECK_VERSION := v1.8.0
STATICCHECK_VERSION := v0.8.2

# $(call INSTALL_TOOL,<module>@<version>) && "$$dir/<tool>" ...: installs the tool, then runs that copy and prints its command.
# dir is GOBIN, or bin in the first GOPATH entry when GOBIN is empty. The recipe's shell resolves it, so make never parses it.
# A Windows go separates GOPATH entries with ; because : follows a drive letter.
# An empty first entry stops the recipe: its bin directory would be /bin.
INSTALL_TOOL = dir="$$(go env GOBIN)" && if [ -z "$$dir" ]; then dir="$$(go env GOPATH)" && os="$$(go env GOHOSTOS)" && \
	if [ "$$os" = windows ]; then dir="$${dir%%;*}"; else dir="$${dir%%:*}"; fi && \
	if [ -z "$$dir" ]; then echo "no directory to install tools to: GOBIN and the first GOPATH entry are empty" >&2; exit 1; fi && \
	dir="$$dir/bin"; fi && \
	GOBIN="$$dir" go install $(1) && set -x

.PHONY: lint
## lint: Run golangci-lint, and actionlint over .github/workflows
lint:
	@echo "Running linters..."
	@$(call INSTALL_TOOL,github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)) && \
	"$$dir/golangci-lint" run$(if $(TAG_LIST),$(space)--build-tags=$(TAG_LIST)) --timeout=5m ./...
	@$(call INSTALL_TOOL,github.com/rhysd/actionlint/cmd/actionlint@$(ACTIONLINT_VERSION)) && \
	"$$dir/actionlint"

.PHONY: gosec
## gosec: Run security scanner
gosec:
	@echo "Running gosec security scanner..."
	@$(call INSTALL_TOOL,github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)) && \
	"$$dir/gosec"$(TAGS_FLAG) -quiet -exclude=G101,G104,G115,G304,G306,G404 ./...

.PHONY: govulncheck
## govulncheck: Check for known vulnerabilities
govulncheck:
	@echo "Running govulncheck..."
	@$(call INSTALL_TOOL,golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)) && \
	"$$dir/govulncheck"$(TAGS_FLAG) ./...

.PHONY: staticcheck
## staticcheck: Run staticcheck linter
staticcheck:
	@echo "Running staticcheck..."
	@$(call INSTALL_TOOL,honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)) && \
	"$$dir/staticcheck"$(TAGS_FLAG) ./...

.PHONY: modverify
## modverify: Verify module integrity against go.sum
modverify:
	@echo "Verifying module integrity..."
	$(GOMOD) verify

.PHONY: trivy
## trivy: Filesystem CVE/secret scan, gated on CRITICAL/HIGH
# test/ ships to no consumer, so it is out of scope for the gate.
trivy:
	@command -v trivy >/dev/null 2>&1 || { \
		echo "trivy not installed - filesystem scan cannot run (see https://trivy.dev/latest/getting-started/installation/)" >&2; \
		exit 1; \
	}; \
	trivy fs --scanners vuln,secret --severity CRITICAL,HIGH --exit-code 1 --skip-dirs test .

.PHONY: trivy-image
## trivy-image: Build the container image and scan it, gated on CRITICAL/HIGH
trivy-image:
	@command -v docker >/dev/null 2>&1 || { echo "docker not installed - image scan cannot run" >&2; exit 1; }; \
	command -v trivy >/dev/null 2>&1 || { echo "trivy not installed - image scan cannot run" >&2; exit 1; }; \
	docker build -t $(DOCKER_IMAGE):$(DOCKER_TAG) . && \
	trivy image --scanners vuln,secret --severity CRITICAL,HIGH --exit-code 1 $(DOCKER_IMAGE):$(DOCKER_TAG)

.PHONY: security
## security: Full security suite (devops.md §8) - gosec, govulncheck, go mod verify, trivy fs + image
security: gosec govulncheck modverify trivy trivy-image
	@echo "Security suite passed"

.PHONY: ci
## ci: Run all CI checks (lint, security, static analysis, tests, build)
ci: tidy vet lint staticcheck security test build build-lib
	@echo ""
	@echo "========================================"
	@echo "CI pipeline completed successfully!"
	@echo "========================================"

.PHONY: fmt
## fmt: Format code
fmt:
	@echo "Formatting code..."
	$(GOFMT) $(PKG_DIR)
	$(GOFMT) $(CMD_DIR)

.PHONY: vet
## vet: Run go vet
vet:
	@echo "Running go vet..."
	$(GOVET) $(PKG_DIR)
	$(GOVET) $(CMD_DIR)

.PHONY: tidy
## tidy: Tidy dependencies
tidy:
	@echo "Tidying dependencies..."
	$(GOMOD) tidy

.PHONY: clean
## clean: Clean build artifacts
clean:
	@echo "Cleaning..."
	$(GOCLEAN)
	rm -f $(BINARY_NAME)
	rm -rf $(COVERAGE_DIR)
	rm -rf $(DIST_DIR)

.PHONY: docker-build
## docker-build: Build Docker image
docker-build:
	@echo "Building Docker image..."
	docker build -t $(DOCKER_IMAGE):$(DOCKER_TAG) .

.PHONY: docker-test
## docker-test: Run tests in Docker
docker-test: docker-build
	@echo "Running tests in Docker..."
	docker run --rm $(DOCKER_IMAGE):$(DOCKER_TAG) make test

.PHONY: docker-run
## docker-run: Run the application in Docker
docker-run: docker-build
	@echo "Running application in Docker..."
	docker run --rm -it $(DOCKER_IMAGE):$(DOCKER_TAG)

.PHONY: help
## help: Display this help message
help:
	@echo "Available targets:"
	@grep -E '^##' Makefile | sed 's/^## //'

.DEFAULT_GOAL := help

.PHONY: test-rfc
## test-rfc: Run RFC 9591 compliance tests
test-rfc:
	@echo "Running RFC 9591 compliance tests..."
	$(GOTEST) -v -race -short -timeout 30s ./test/rfc/...

.PHONY: test-rfc-full
## test-rfc-full: Run ALL RFC 9591 tests including intensive timing tests
test-rfc-full:
	@echo "Running RFC 9591 compliance tests (full mode with timing tests)..."
	$(GOTEST) -v -race -timeout 120s ./test/rfc/...

.PHONY: coverage-rfc
## coverage-rfc: Generate coverage for RFC tests
coverage-rfc:
	@echo "Generating coverage for RFC tests..."
	@mkdir -p $(COVERAGE_DIR)
	$(GOTEST) -v -race -coverprofile=$(COVERAGE_DIR)/rfc.out -covermode=atomic ./test/rfc/...
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/rfc.out

SUBMODULE_TAGS := 
# Builds never resolve through a workspace (dependency-resolution.md §2).
export GOWORK=off

# release-alpha is the vendored template in make/release-alpha.mk; its inputs are defined before the include, AGENT_GIT resolved from PATH with $(wildcard), which runs no process.
ifeq ($(origin AGENT_GIT),undefined)
AGENT_GIT := $(firstword $(wildcard $(addsuffix /agent-git.sh,$(subst :, ,$(PATH)))))
endif
REPO_NAME ?= go-frost
RELEASE_REMOTE ?= origin

include make/release-alpha.mk

# A PR adds changelog.d/<issue>-<slug>.md; `make changelog-assemble VERSION=...` folds the fragments, then `make release-alpha VERSION=...` (release-versioning.md §5).
.PHONY: changelog-assemble check-changelog-fragments
unexport CL_VERSION CL_REPO CL_AGENT_GIT
## changelog-assemble: Fold [Unreleased] and changelog.d/ into a release section and commit (VERSION=vX.Y.Z-alpha)
changelog-assemble: override export CL_VERSION   := $(value VERSION)
changelog-assemble: override export CL_REPO      := $(value REPO_NAME)
changelog-assemble: override export CL_AGENT_GIT := $(value AGENT_GIT)
changelog-assemble:
	@sh make/changelog-assemble.sh

release-alpha: check-changelog-fragments

check-changelog-fragments:
	@test -z "$$(find changelog.d -mindepth 1 -maxdepth 1 -type f ! -name .gitkeep 2>/dev/null)" || { echo 'ERROR: changelog.d/ still holds fragments. Run make changelog-assemble VERSION=vX.Y.Z-alpha first: it folds them into the release section of CHANGELOG.md and commits that, so no entry is left behind a published tag'; exit 1; }

.PHONY: test-release-alpha
## test-release-alpha: Regression-test make release-alpha and changelog-assemble against a temporary remote
test-release-alpha:
	bash make/release-alpha_test.sh

.PHONY: test-build-tags
## test-build-tags: Check with make -n that GO_BUILD_TAGS reaches the build, test, lint and scan commands
test-build-tags:
	bash make/build-tags_test.sh

.PHONY: test-gates
## test-gates: Check with stub tools that lint and security fail when a tool is missing or fails
test-gates:
	bash make/gates_test.sh

.PHONY: deps-latest

deps-latest:
	@GOWORK=off sh -c ' \
	SELF=$$(go list -m); \
	for m in $$(go list -m -f "{{if not .Indirect}}{{.Path}}{{end}}" all 2>/dev/null | grep "^github.com/jeremyhahn/" | grep -vx "$$SELF"); do \
	  case "$$(go list -m -f "{{if .Replace}}{{.Replace.Path}}{{end}}" "$$m" 2>/dev/null)" in .*|/*) continue;; esac; \
	  V=$$(go list -m -versions "$$m" 2>/dev/null | tr " " "\n" | tail -1); \
	  if [ -n "$$V" ] && [ "$$V" != "$$m" ]; then go get "$$m@$$V" || exit 1; fi; \
	done; go mod tidy'
