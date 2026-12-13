# Makefile for mothx-runner.
#
# The Go commands mirror the project's acceptance checklist (AGENTS.md):
# gofmt, vet, tests, race tests on lifecycle-heavy packages, and a compile
# check for every supported GOOS. `make` with no target builds the CLI.

GO     ?= go
GOFMT  ?= gofmt
BIN    ?= mothx-runner
DIST   ?= dist
PKG    := ./cmd/mothx-runner

# Cross-compile targets are space-separated GOOS values (see `make cross`).
GOOS ?= $(shell $(GO) env GOOS)
export GOOS

EXE :=
ifeq ($(GOOS),windows)
EXE := .exe
endif

CROSS_GOOS ?= linux darwin windows freebsd openbsd netbsd dragonfly

.DEFAULT_GOAL := all

.PHONY: help
help: ## Show this help
	@echo "Usage: make <target>"
	@echo ""
	@echo "Targets:"
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_.-]+:.*##/ {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

.PHONY: all
all: build ## Build the CLI (default target)

.PHONY: build
build: ## Build the CLI into the project root
	$(GO) build -trimpath -o $(BIN)$(EXE) $(PKG)

.PHONY: tasker
tasker: ## Build the remote tasker (developer tool) into the project root
	$(GO) build -trimpath -o mothx-tasker$(EXE) ./hack/tasker

.PHONY: install
install: ## Install the CLI into GOBIN
	$(GO) install -trimpath $(PKG)

.PHONY: test
test: ## Run the full test suite
	$(GO) test ./...

.PHONY: race
race: ## Run race-enabled tests on concurrency-sensitive packages
	$(GO) test -race ./internal/exec/ ./internal/policy/ ./runner/

.PHONY: vet
vet: ## Run go vet
	$(GO) vet ./...

.PHONY: fmt
fmt: ## Format all Go sources in place
	$(GOFMT) -w .

.PHONY: fmt-check
fmt-check: ## Fail if any Go source is not gofmt-clean
	@out=$$($(GOFMT) -l .); if [ -n "$$out" ]; then \
		echo "gofmt needed for:"; echo "$$out"; exit 1; \
	fi

.PHONY: check
check: fmt-check vet test ## Run formatting, vet and tests (CI gate)

.PHONY: cross
cross: ## Compile-check all supported GOOS
	@set -e; for os in $(CROSS_GOOS); do \
		echo "==> GOOS=$$os"; GOOS=$$os $(GO) build ./...; \
	done

.PHONY: dist
dist: ## Build per-platform CLI binaries into dist/
	@mkdir -p $(DIST)
	@set -e; for target in linux/amd64 darwin/arm64 darwin/amd64 windows/amd64 freebsd/amd64; do \
		os=$${target%/*}; arch=$${target#*/}; ext=; \
		if [ "$$os" = windows ]; then ext=.exe; fi; \
		out=$(DIST)/$(BIN)-$$os-$$arch$$ext; \
		echo "==> $$out"; GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -o $$out $(PKG); \
	done

.PHONY: dist-tasker
dist-tasker: ## Build per-platform tasker binaries into dist/
	@mkdir -p $(DIST)
	@set -e; for target in linux/amd64 windows/amd64 darwin/arm64; do \
		os=$${target%/*}; arch=$${target#*/}; ext=; \
		if [ "$$os" = windows ]; then ext=.exe; fi; \
		out=$(DIST)/mothx-tasker-$$os-$$arch$$ext; \
		echo "==> $$out"; GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -o $$out ./hack/tasker; \
	done

.PHONY: doctor
doctor: build ## Probe the host's sandbox backend and report capabilities
	./$(BIN)$(EXE) doctor

.PHONY: selftest
selftest: build ## Run the escape-case suite against the host backend
	./$(BIN)$(EXE) selftest

.PHONY: podman-test
podman-test: ## Test the Linux binary in an Alpine rootfs via podman
	./hack/podman-linux-test.sh

.PHONY: verify
verify: check race cross selftest ## Full local verification: checks, race, cross, selftest

.PHONY: cover
cover: ## Write a coverage profile to coverage.txt
	$(GO) test -coverprofile=coverage.txt ./...

.PHONY: clean
clean: ## Remove build outputs and coverage artifacts
	rm -f $(BIN) $(BIN).exe mothx-tasker mothx-tasker.exe
	rm -rf $(DIST) coverage.txt
