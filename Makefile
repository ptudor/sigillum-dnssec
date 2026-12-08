# Sigillum DNSSEC root Makefile
# Builds all services for the specified platform

PROJECTS = signer \
           validator

.PHONY: all build build-linux build-linux-arm64 build-darwin build-darwin-arm64 build-freebsd \
        test check-shared clean deps help

# Default target
all: build

# Build for current platform
build:
	@for dir in $(PROJECTS); do \
		echo "Building $$dir..."; \
		$(MAKE) -C $$dir build || exit 1; \
	done
	@echo "All builds complete."

# Build for Linux amd64
build-linux:
	@for dir in $(PROJECTS); do \
		echo "Building $$dir for linux/amd64..."; \
		$(MAKE) -C $$dir build-linux || exit 1; \
	done
	@echo "All Linux amd64 builds complete."

# Build for Linux arm64
build-linux-arm64:
	@for dir in $(PROJECTS); do \
		echo "Building $$dir for linux/arm64..."; \
		$(MAKE) -C $$dir build-linux-arm64 || exit 1; \
	done
	@echo "All Linux arm64 builds complete."

# Build for macOS amd64
build-darwin:
	@for dir in $(PROJECTS); do \
		echo "Building $$dir for darwin/amd64..."; \
		$(MAKE) -C $$dir build-darwin || exit 1; \
	done
	@echo "All macOS amd64 builds complete."

# Build for macOS arm64 (Apple Silicon)
build-darwin-arm64:
	@for dir in $(PROJECTS); do \
		echo "Building $$dir for darwin/arm64..."; \
		$(MAKE) -C $$dir build-darwin-arm64 || exit 1; \
	done
	@echo "All macOS arm64 builds complete."

# Build for FreeBSD amd64
build-freebsd:
	@for dir in $(PROJECTS); do \
		echo "Building $$dir for freebsd/amd64..."; \
		$(MAKE) -C $$dir build-freebsd || exit 1; \
	done
	@echo "All FreeBSD amd64 builds complete."

# Packages both modules need exist as identical copies, one per module.
check-shared:
	@sh scripts/check-shared-sources.sh

# Run tests in all projects
test: check-shared
	@for dir in $(PROJECTS); do \
		echo "Testing $$dir..."; \
		$(MAKE) -C $$dir test || exit 1; \
	done
	@echo "All tests complete."

# Clean all build artifacts
clean:
	@for dir in $(PROJECTS); do \
		echo "Cleaning $$dir..."; \
		$(MAKE) -C $$dir clean || true; \
	done
	@echo "All projects cleaned."

# Update dependencies in all projects
deps:
	@for dir in $(PROJECTS); do \
		echo "Updating deps in $$dir..."; \
		cd $$dir && go mod tidy && cd ..; \
	done
	@echo "All dependencies updated."

# Show help
help:
	@echo "Sigillum DNSSEC Build System"
	@echo ""
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@echo "  build              Build all projects for current platform"
	@echo "  build-linux        Build all for Linux amd64"
	@echo "  build-linux-arm64  Build all for Linux arm64"
	@echo "  build-darwin       Build all for macOS amd64"
	@echo "  build-darwin-arm64 Build all for macOS arm64 (Apple Silicon)"
	@echo "  build-freebsd      Build all for FreeBSD amd64"
	@echo "  test               Run tests in all projects"
	@echo "  check-shared       Verify the shared packages are identical in both modules"
	@echo "  clean              Remove build artifacts"
	@echo "  deps               Update Go dependencies"
	@echo "  release-check      Validate release configuration"
	@echo "  snapshot           Build all release binaries and packages"
	@echo "  update-notices     Rebuild releases and refresh dependency notices"
	@echo "  help               Show this help"
	@echo ""
	@echo "Projects:"
	@for dir in $(PROJECTS); do echo "  - $$dir"; done

# GitHub uses the same GoReleaser configuration as local snapshot builds.
GORELEASER ?= goreleaser
PYTHON ?= python3
GO_LICENSE ?=
.PHONY: release-check snapshot update-notices
release-check:
	$(GORELEASER) check

# Signs with a throwaway key and verifies the result; see scripts/snapshot.sh.
snapshot:
	sh scripts/snapshot.sh $(GORELEASER)

# Keep these steps ordered, including under make -j: packages must contain the
# refreshed notices before the final check compares them with build metadata.
update-notices:
	$(MAKE) snapshot
	$(PYTHON) scripts/update-notices.py $(if $(GO_LICENSE),--go-license "$(GO_LICENSE)")
	$(MAKE) snapshot
	$(PYTHON) scripts/update-notices.py --check $(if $(GO_LICENSE),--go-license "$(GO_LICENSE)")
