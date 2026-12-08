BINARY      := defenseclaw
GATEWAY     := defenseclaw-gateway
ACP_GUARD   := defenseclaw-acp
HOOK_LAUNCHER := defenseclaw-hook
VERSION     := 1.0.0
.DEFAULT_GOAL := help
# Stamp the source commit and build time so `defenseclaw version` names the
# build (goreleaser does the same for releases).
GIT_COMMIT  := $(or $(shell git rev-parse --short HEAD 2>/dev/null),unknown)
BUILD_DATE  := $(or $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null),unknown)
BUILD_INFO_LDFLAGS := -X main.commit=$(GIT_COMMIT) -X main.date=$(BUILD_DATE)
# Not named GOFLAGS: make exports a variable that is also set in the environment, and go
# then reads this -ldflags value as its own GOFLAGS setting and refuses to build.
GO_BUILD_FLAGS := -ldflags "-X main.version=$(VERSION) $(BUILD_INFO_LDFLAGS)"
VENV        := .venv
GOBIN       := $(shell go env GOPATH)/bin
# The golangci-lint that `make go-lint` runs (#1228); scripts/install-dev.sh
# installs the same version. `go run` builds it with this repo's toolchain, so
# an older golangci-lint on PATH never decides the result. Set GOLANGCI_LINT
# to run a local binary instead.
GOLANGCI_LINT_VERSION := v2.14.0
GOLANGCI_LINT ?= go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
# golangci-lint reports only issues on lines changed since the merge base with
# this ref: the tree still carries older findings (#1228). Empty lints all.
GOLANGCI_LINT_BASE ?= origin/main
PLUGIN_DIR  := extensions/defenseclaw
# Where sync-openclaw-extension copies the plugin: the tree //go:embed reads. The connector tests point
# it at a scratch folder to run the sync itself (GAP-2272); builds never set it.
OPENCLAW_EMBED_DIR ?= internal/gateway/connector/openclaw_extension
# Packages the OpenClaw plugin loads from its own node_modules: each "dependencies" entry of
# its package.json plus js-yaml's dependency argparse. OpenClaw refuses to load a plugin whose
# declared dependency is missing, so the embed and the source install copy all of them, and
# cli/defenseclaw/extension_fingerprint.py allows exactly these (GAP-0189).
PLUGIN_RUNTIME_DEPS := js-yaml argparse undici
EXTENSION_FINGERPRINT := cli/defenseclaw/_data/plugin/extension-runtime-fingerprint.json
RUFF        := $(shell if [ -x "$(VENV)/bin/ruff" ]; then printf '%s' "$(VENV)/bin/ruff"; elif command -v ruff >/dev/null 2>&1; then command -v ruff; else printf '%s' "$(VENV)/bin/ruff"; fi)
SOURCE_PLUGIN_INSTALL_TARGET = $(if $(filter openclaw,$(CONNECTOR)),plugin-install,maybe-openclaw-plugin-install)
# The gateway package can exceed go test's default 10m deadline (race-enabled
# or not) without any individual test hanging; targets that run all or most
# of it set this timeout.
GO_TEST_TIMEOUT ?= 60m
# Race-enabled, the gateway and audit packages each take well over an hour as
# one test binary. gateway-test and go-test-cov run them as this many parallel
# shards (scripts/go_test_shards.py, balanced on the recorded test times like CI); each shard keeps
# GO_TEST_TIMEOUT.
GO_TEST_SHARDS ?= 8
GO_SHARD_RUN = $(HOST_PYTHON) scripts/go_test_shards.py --timings scripts/test-timings/go-linux.json --shard-count $(GO_TEST_SHARDS)
# -race also turns on checkptr in every package. In the transpiled SQLite
# (modernc.org) that every audit store runs, checkptr alone doubles the cost
# of the race suites; race detection stays on everywhere. CI uses the same flags.
GO_RACE_FLAGS := -race -gcflags=modernc.org/...=-d=checkptr=0

DIST_DIR    := dist

# Cross-platform virtualenv / executable layout. Windows Python venvs expose
# console entry points under Scripts/ (not bin/) and binaries carry a .exe
# suffix, which Go also appends to its build output. Detect the host once and
# parameterize the handful of install paths that differ so `make install` works
# on hosted Windows runners (the connector contract matrix) as well as
# Linux/macOS. $(OS) is set to "Windows_NT" by Windows itself and inherited by
# the MSYS/Git-Bash shell make runs there; it is unset elsewhere.
ifeq ($(OS),Windows_NT)
PYTHON ?= python
# PowerShell's inherited PATH places System32 before MSYS. Make recipes rely on
# POSIX utilities such as find, cp, ln, and rm, so prefer the MSYS toolchain;
# otherwise Windows find.exe interprets GNU find arguments and prints
# "FIND: Parameter format not correct" while silently skipping work.
export PATH := /usr/bin:$(PATH)
# GNU Make runs these recipes through MSYS, whose HOME defaults to
# /home/<user>. Native PowerShell and the installed DefenseClaw CLI use
# USERPROFILE instead, so deriving install paths from HOME silently places a
# second copy under C:\msys64\home that PowerShell never executes. Convert the
# native profile path to an MSYS path for recipe compatibility while keeping
# every installed artifact in the real Windows user profile.
USER_HOME := $(shell if [ -n "$$USERPROFILE" ]; then cygpath -u "$$USERPROFILE" 2>/dev/null || printf '%s' "$$USERPROFILE"; else printf '%s' "$$HOME"; fi)
VENV_BIN := $(VENV)/Scripts
EXE      := .exe
else
PYTHON ?= python3
USER_HOME := $(HOME)
VENV_BIN := $(VENV)/bin
EXE      :=
endif

INSTALL_DIR := $(USER_HOME)/.local/bin
DC_EXT_DIR  := $(USER_HOME)/.defenseclaw/extensions/defenseclaw
OC_EXT_DIR  := $(USER_HOME)/.openclaw/extensions/defenseclaw
# Set when make all stopped a running Windows gateway to replace it (GAP-1784).
SOURCE_GATEWAY_STOPPED := $(or $(DEFENSECLAW_HOME),$(USER_HOME)/.defenseclaw)/.make-all-stopped-gateway

# _bundle-data is a prerequisite of the target that creates $(VENV), so a
# fresh checkout cannot use the project interpreter while staging its first
# wheel/editable install. The runtime-asset expander is deliberately
# standard-library-only; select the venv interpreter when it already exists
# and otherwise use the host Python available on every supported installer/CI
# platform. Dependency-bearing scripts continue to use $(VENV_BIN)/python.
# On Windows, "python3" is often the Microsoft Store alias, which is on PATH
# but only prints an install hint. Use the first interpreter that runs.
HOST_PYTHON := $(shell for p in python3 python "py -3"; do if $$p -c 'import sys' >/dev/null 2>&1; then printf '%s' "$$p"; exit 0; fi; done; printf '%s' python3)
BOOTSTRAP_PYTHON := $(shell if [ -x "$(VENV_BIN)/python$(EXE)" ]; then printf '%s' "$(VENV_BIN)/python$(EXE)"; else printf '%s' "$(HOST_PYTHON)"; fi)

.PHONY: help all path doctor uninstall quickstart llm-setup \
        build install cli-install dev-install pycli dev-pycli gateway gateway-cross gateway-run start gateway-install \
        plugin plugin-install amp-plugin-typecheck maybe-openclaw-plugin-install extensions test cli-test cli-test-cov tui-test gateway-test connector-test go-test-cov \
        packaging-macos-test packaging-macos-bundle packaging-linux-enterprise packaging-macos-enterprise packaging-windows-managed-gateway-zip packaging-windows-enterprise-installer packaging-windows-avc-buildkit packaging-managed-windows-bundle packaging-windows-managed-bundle macos-app-license-check macos-app-upstream-check macos-app-build macos-app-test macos-app-test-scripts macos-app-release macos-app-release-verify \
        security-suite-test security-suite-eval contextual-judge-test \
        connector-matrix-test go-connector-matrix-test py-connector-matrix-test \
        test-verbose test-file lint py-lint go-lint go-vet go-lint-analyzers go-mod-no-toolchain check-quiet-startup repro-flags-parity assemble-parity ts-test rego-test clean \
        check check-audit-actions check-error-codes check-schemas check-sandbox-key-names telemetry-generate telemetry-check generate-guardrail-catalog check-guardrail-catalog catalogs check-catalogs check-opencode-plugins skill-check check-managed-paths check-grafana-dashboards check-observability-v8-hard-cut check-v7 check-provider-coverage check-llm-catalog check-llm-catalog-live check-version-sync \
        set-version \
        _bundle-data _stage-extension-fingerprint _checkout-write-preflight _source-install-preflight _source-install-dev-preflight _source-dev-install source-migrate source-acp-refresh source-restart-gateway \
        proto proto-check proto-tools \
        dist dist-cli dist-fleet-assets dist-gateway dist-installers dist-requirements dist-test dist-checksums dist-clean \
        cowork-vm-packages cowork-vm-test

# ---------------------------------------------------------------------------
# Developer workflow help
# ---------------------------------------------------------------------------

help:
	@echo "DefenseClaw source-development workflow"
	@echo ""
	@echo "  make all      Build and activate this checkout with a test-ready environment."
	@echo "                This is the normal local development path."
	@echo "  make build    Build all local artifacts and the test-ready environment."
	@echo "                May update .venv; does not publish checkout artifacts or"
	@echo "                change managed installation state."
	@echo "  make test     Run the Python and race-enabled Go test suites."
	@echo "  make check    Run the standard validation suite."
	@echo "  make clean    Remove local build artifacts."
	@echo ""
	@echo "Common developer options:"
	@echo "  make all NO_QUICKSTART=1   rebuild/install without first-run setup"
	@echo "  make all CONNECTOR=none    rebuild/install without connector setup"

# ---------------------------------------------------------------------------
# Version stamping
# ---------------------------------------------------------------------------
# The manually dispatched release workflow owns the candidate version, stamps
# it into an isolated build checkout, and creates the remote tag only after
# every native gate and the protected release approval succeed. A version-only
# PR is not required. Local devs who want to stage a version for a manual smoke
# test of `make dist` can use this target as a friendly wrapper.
#
#   make set-version VERSION=0.4.1
#
# Refuses to run without an explicit VERSION= override — the implicit
# default of $(VERSION) would silently re-stamp the current pinned value.
set-version:
	@if [ -z "$(filter-out $(file < /dev/null),$(MAKEOVERRIDES))" ] || ! echo "$(MAKEOVERRIDES)" | grep -q 'VERSION='; then \
		echo "usage: make set-version VERSION=X.Y.Z" >&2; \
		exit 64; \
	fi
	@scripts/stamp-version.sh "$(VERSION)"

# CI gate that fails when any checked-in version source, lockfile, gateway
# runtime schema, or reviewed source-install identity disagrees. Mirrors the
# contract enforced by scripts/stamp-version.sh and the protected release job.
check-version-sync:
	@$(HOST_PYTHON) scripts/source_release_identity.py check

# ---------------------------------------------------------------------------
# `make all` — one-shot build → install → PATH → quickstart
# ---------------------------------------------------------------------------
# Designed so a fresh clone only needs:
#
#   make all
#
# to reach a working guardrail. Everything downstream (install.sh,
# install-dev.sh, `defenseclaw quickstart`) is wired to behave the
# same way non-interactively, so CI and local dev share one codepath.
#
# Order matters:
#   1. install — produces every binary and links into $(INSTALL_DIR)
#   2. path    — ensures $(INSTALL_DIR) is on the user's shell PATH so
#                `defenseclaw` resolves in *new* shells; current shell
#                gets a reminder to source the rc file.
#   3. quickstart — runs the CLI binary we just built, so even a stale
#                shell PATH does not block the handoff.
#
# We also honour NO_QUICKSTART=1 and NO_PATH=1 as escape hatches for
# CI jobs that only want the binaries.
all: _source-install-dev-preflight
	@# 1.0 deletes a 0.x audit history when its gateway first opens it; keep a
	@# copy first, as the release installers do (GAP-1469).
	@$(HOST_PYTHON) ./scripts/keep-pre-1.0-audit-history.py
	@$(MAKE) --no-print-directory _source-dev-install
	@$(MAKE) --no-print-directory source-migrate
	@$(MAKE) --no-print-directory source-acp-refresh
	@$(MAKE) --no-print-directory source-restart-gateway
	@# Pre-1.0 installers left their retired binaries behind; install.sh
	@# removes them, so a source install must too (GAP-0053).
	@$(HOST_PYTHON) ./scripts/sweep-pre-1.0-install-custody.py
	@$(MAKE) --no-print-directory path
	@$(MAKE) --no-print-directory quickstart
	@$(MAKE) --no-print-directory llm-setup
	@echo ""
	@# Say "ready" only when this account's gateway answers; a gateway that
	@# could not start (for example, its port is held by another account)
	@# is otherwise easy to miss above the LLM setup output.
	@if "$(INSTALL_DIR)/defenseclaw-gateway" status >/dev/null 2>&1; then \
		echo "╭────────────────────────────────────────────────────────────╮"; \
		echo "│  DefenseClaw is installed and ready.                       │"; \
		echo "╰────────────────────────────────────────────────────────────╯"; \
	else \
		echo "╭────────────────────────────────────────────────────────────╮"; \
		echo "│  DefenseClaw is installed, but its gateway is not running. │"; \
		echo "╰────────────────────────────────────────────────────────────╯"; \
		echo "  defenseclaw-gateway status   # shows why, and the fix"; \
		echo "  defenseclaw-gateway start    # start it"; \
	fi
	@echo "  Built DefenseClaw $(VERSION) (commit $(GIT_COMMIT)) from this checkout."
	@echo ""
	@echo "Try it out:"
	@echo "  defenseclaw            # launch the TUI"
	@echo "  defenseclaw doctor     # health check"
	@echo "  defenseclaw version    # CLI / gateway / plugin versions"
	@echo ""

# Bring existing data (for example from a release install this checkout
# replaced) to this checkout's config schema and seeded rule packs, as the
# release upgrade does. migrate is idempotent and keeps edited rule packs.
source-migrate: _source-install-preflight
	@data_dir="$${DEFENSECLAW_HOME:-$$HOME/.defenseclaw}"; \
	if [ -f "$$data_dir/config.yaml" ]; then \
		if ! "$(INSTALL_DIR)/defenseclaw$(EXE)" migrate; then \
			echo "  Could not migrate the existing config — fix the error above, then re-run: defenseclaw migrate"; \
			exit 1; \
		fi; \
	fi

# make all replaced defenseclaw-acp, so every ACP editor entry DefenseClaw
# wrote still pins the old guard digest and fails closed. Re-pin the entries
# that start this install's guard, as the release upgrade does. Best effort.
source-acp-refresh: _source-install-preflight
	@data_dir="$${DEFENSECLAW_HOME:-$$HOME/.defenseclaw}"; \
	guard="$(INSTALL_DIR)/$(ACP_GUARD)$(EXE)"; \
	if [ -f "$$data_dir/config.yaml" ] && [ -f "$$guard" ]; then \
		if ! "$(INSTALL_DIR)/defenseclaw$(EXE)" acp refresh --guard-path "$$guard"; then \
			echo "  Could not re-pin the ACP guard in your editor entries. Run: defenseclaw acp refresh"; \
		fi; \
	fi

# A running gateway keeps the binary it started with after make all replaced
# it, so the CLI and the gateway differed and doctor called the old process a
# stranger on the port (GAP-1575). Restart it to load this build. Its output
# is dropped, so first say when this start applies the one-time pre-1.0 audit
# upgrade, which takes minutes on a large history (GAP-2027).
source-restart-gateway: _source-install-preflight
	@upgrade_note() { \
		if $(HOST_PYTHON) ./scripts/keep-pre-1.0-audit-history.py --pending 2>/dev/null; then \
			echo "  Upgrading the audit database before the gateway starts (one time; a large history can take a few minutes)..."; \
		fi; \
	}; \
	if [ -f "$(SOURCE_GATEWAY_STOPPED)" ]; then \
		rm -f "$(SOURCE_GATEWAY_STOPPED)"; \
		upgrade_note; \
		if "$(INSTALL_DIR)/$(GATEWAY)$(EXE)" start >/dev/null 2>&1; then \
			echo "  ✓ Started the gateway again on this build"; \
		else \
			echo "  ! Could not start the gateway on this build. Run: defenseclaw-gateway start"; \
		fi; \
	elif "$(INSTALL_DIR)/$(GATEWAY)$(EXE)" status >/dev/null 2>&1; then \
		upgrade_note; \
		if "$(INSTALL_DIR)/$(GATEWAY)$(EXE)" restart >/dev/null 2>&1; then \
			echo "  ✓ Restarted the running gateway so it runs this build"; \
		else \
			echo "  ! Could not restart the running gateway; it still runs the previous build. Run: defenseclaw-gateway restart"; \
		fi; \
	fi

path: _source-install-preflight
	@if [ "$${NO_PATH:-0}" = "1" ]; then \
		echo "NO_PATH=1 set — skipping PATH update"; \
	else \
		./scripts/add-to-path.sh "$(INSTALL_DIR)" $${YES:+--yes} || { \
			echo "  PATH update skipped. Add manually:"; \
			echo "    export PATH=\"$(INSTALL_DIR):\$$PATH\""; \
		}; \
	fi

# Run the freshly-installed CLI binary directly so a stale shell PATH
# doesn't invoke an older `defenseclaw` still sitting earlier in PATH.
# The CLI handles its own idempotence, so repeated `make all` is safe.
# An existing config is kept as it is (first-run setup would replace its
# connectors and modes with the defaults); only newly detected hook connectors
# are added, unless CONNECTOR or PROFILE asks for first-run setup.
# When no TTY is available, the follow-up additive setup observes only newly
# detected hook connectors, preserves existing modes, and restarts the gateway
# only when it actually adds a connector.
quickstart: _source-install-preflight
	@profile="$${PROFILE:-observe}"; \
	if [ "$${NO_QUICKSTART:-0}" = "1" ]; then \
		echo "NO_QUICKSTART=1 set — skipping quickstart"; \
	elif [ "$${CONNECTOR:-}" = "none" ]; then \
		echo "CONNECTOR=none set — skipping first-run setup"; \
		echo "  Run later: defenseclaw init"; \
	else \
		if [ -x "$(INSTALL_DIR)/defenseclaw" ]; then \
			dc_bin="$(INSTALL_DIR)/defenseclaw"; \
		elif [ -x "$(VENV)/bin/defenseclaw" ]; then \
			dc_bin="$(VENV)/bin/defenseclaw"; \
		else \
			echo "  Could not locate the defenseclaw binary."; \
			echo "  Developers: run 'make all'. Release installs: run 'defenseclaw upgrade'."; \
			exit 1; \
		fi; \
		cfg_file="$${DEFENSECLAW_CONFIG:-$${DEFENSECLAW_HOME:-$$HOME/.defenseclaw}/config.yaml}"; \
		if [ -n "$${CONNECTOR:-}" ]; then \
			if ! "$$dc_bin" init --non-interactive --yes \
				--connector "$${CONNECTOR}" \
				--profile "$$profile" \
				--scanner-mode "$${SCANNER_MODE:-local}" \
				--no-start-gateway --verify; then \
				echo "  Quickstart reported errors — run 'defenseclaw doctor' to investigate"; \
				exit 1; \
			fi; \
		elif [ -z "$${PROFILE:-}" ] && [ -f "$$cfg_file" ]; then \
			echo "  • Existing config kept ($$cfg_file); change connectors or modes with: defenseclaw init"; \
			if ! "$$dc_bin" setup --add-detected --yes --restart; then \
				echo "  Could not add newly detected connectors — fix the error above, then re-run: defenseclaw setup --add-detected --yes"; \
				exit 1; \
			fi; \
		elif [ -t 0 ] && [ -t 1 ] && [ "$${CI:-}" != "true" ]; then \
			if ! "$$dc_bin" init \
				--scanner-mode "$${SCANNER_MODE:-local}" \
				--no-start-gateway --verify; then \
				echo "  Quickstart reported errors — run 'defenseclaw doctor' to investigate"; \
				exit 1; \
			fi; \
		else \
			if ! "$$dc_bin" init --non-interactive --yes \
				--profile "$$profile" \
				--scanner-mode "$${SCANNER_MODE:-local}" \
				--no-start-gateway --verify; then \
				echo "  Quickstart reported errors — run 'defenseclaw doctor' to investigate"; \
				exit 1; \
			fi; \
			if ! "$$dc_bin" setup --add-detected --yes --restart; then \
				echo "  Could not add newly detected connectors — fix the error above, then re-run: defenseclaw setup --add-detected --yes"; \
				exit 1; \
			fi; \
		fi; \
	fi

# Post-install interactive prompt for DEFENSECLAW_LLM_KEY + llm.model.
# Quickstart sets up the config skeleton non-interactively; this target
# fills in the two values that actually require a human (API key, model
# choice). Silently skipped when:
#   - stdin is not a TTY (CI, pipes, `make all < /dev/null`)
#   - NO_LLM_SETUP=1 or YES=1 is set (explicit opt-out)
#   - CI=true (GitHub Actions / GitLab / most CI runners)
# The script itself is idempotent: if both values are already present
# it exits without prompting, so rerunning `make all` is a no-op.
llm-setup: _source-install-preflight
	@if [ "$${NO_LLM_SETUP:-0}" = "1" ] || [ "$${YES:-0}" = "1" ] \
	    || [ "$${CI:-}" = "true" ] || [ ! -t 0 ] || [ ! -t 1 ]; then \
		echo "  Skipping interactive LLM setup (non-TTY or NO_LLM_SETUP=1)."; \
		echo "  Configure later with:"; \
		echo "    defenseclaw setup llm          # unified LLM (key + model, shared by judge + scanners)"; \
		echo "    defenseclaw setup llm --show   # inspect the currently configured LLM"; \
	else \
		./scripts/setup-llm.sh || { \
			echo "  LLM setup exited with errors — rerun with: defenseclaw setup llm"; \
			true; \
		}; \
	fi

# Thin wrappers over the CLI so operators never need to remember whether
# the binary is on PATH yet. Both fall through to the venv binary when
# the installed symlink is missing (e.g. after `make clean`).
doctor:
	@if [ -x "$(INSTALL_DIR)/defenseclaw" ]; then \
		"$(INSTALL_DIR)/defenseclaw" doctor $(ARGS); \
	elif [ -x "$(VENV)/bin/defenseclaw" ]; then \
		"$(VENV)/bin/defenseclaw" doctor $(ARGS); \
	else \
		echo "defenseclaw not installed — run 'make all' first"; exit 1; \
	fi

uninstall:
	@if [ -x "$(INSTALL_DIR)/defenseclaw" ]; then \
		"$(INSTALL_DIR)/defenseclaw" uninstall $(ARGS); \
	elif [ -x "$(VENV)/bin/defenseclaw" ]; then \
		"$(VENV)/bin/defenseclaw" uninstall $(ARGS); \
	else \
		echo "defenseclaw not installed — nothing to uninstall"; \
	fi

# ---------------------------------------------------------------------------
# Aggregate targets
# ---------------------------------------------------------------------------

build: pycli gateway plugin
	@echo ""
	@echo "All components built:"
	@echo "  • Python CLI   → $(VENV_BIN)/defenseclaw$(EXE)"
	@echo "  • Go gateway   → ./$(GATEWAY)$(EXE)"
	@echo "  • ACP guard    → ./$(ACP_GUARD)$(EXE)"
	@echo "  • OpenClaw plugin → $(PLUGIN_DIR)/dist/"
	@echo ""
	@echo "Build only: checkout artifacts were not published and managed install state was not changed."
	@echo "The repository-local .venv may have been created or updated."
	@echo "The local environment is test-ready; run 'make test' next."
	@echo "To activate this exact checkout for development, run 'make all'."

install: _source-install-preflight cli-install gateway-install $(SOURCE_PLUGIN_INSTALL_TARGET)
	@./scripts/source-install-preflight.sh claim \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@echo ""
	@echo "All components installed:"
	@echo "  • Python CLI   → $(VENV_BIN)/defenseclaw$(EXE)  (activate with: source $(VENV_BIN)/activate)"
	@echo "  • Go gateway   → $(INSTALL_DIR)/$(GATEWAY)$(EXE)"
	@echo "  • ACP guard    → $(INSTALL_DIR)/$(ACP_GUARD)$(EXE)"
	$(if $(filter Windows_NT,$(OS)),@echo "  • Hook launcher → $(INSTALL_DIR)/$(HOOK_LAUNCHER).exe",)
	@if [ "$${CONNECTOR:-}" = "openclaw" ]; then \
		echo "  • OpenClaw plugin → ~/.defenseclaw/extensions/defenseclaw/"; \
	else \
		echo "  • OpenClaw plugin skipped (set CONNECTOR=openclaw to install it)"; \
	fi
	@echo ""
	@echo "Next steps:"
	@echo "  source $(VENV)/bin/activate"
	@echo "  defenseclaw              # launch the interactive TUI (first run starts setup wizard)"
	@echo "  defenseclaw init         # or initialize via CLI (scripting / CI)"
	@echo "  defenseclaw --help       # see all CLI commands"
	@echo ""

# The install summary already reports a skipped plugin, so stay quiet here
# (an unset CONNECTOR was echoed as "CONNECTOR=codex", GAP-2050).
maybe-openclaw-plugin-install: _source-install-preflight
	@if [ "$${CONNECTOR:-}" = "openclaw" ]; then \
		$(MAKE) plugin-install; \
	fi

# ---------------------------------------------------------------------------
# Individual build targets
# ---------------------------------------------------------------------------

dev-install: _source-install-preflight
	@./scripts/install-dev.sh

# pycli owns the one local source environment used by build, activation,
# tests, checks, and lint. Source development never needs a separate
# production-only venv: release packaging selects its runtime dependencies
# independently. It also depends on _bundle-data so every editable install
# (and the downstream `make all` / `make build`) sees the latest bundled
# assets — Grafana dashboards, splunk_local_bridge, guardrail policy bundles,
# and codeguard skills. The runtime resolves these via
# importlib.resources.files("defenseclaw") / "_data", which in
# editable mode points straight at cli/defenseclaw/_data/. Without
# the dependency, edits under bundles/local_observability_stack/ or
# policies/guardrail/ silently lag behind every wheel-install
# until someone remembers to run `make dist-cli` (the only other
# call site for _bundle-data). That stale-mirror failure mode bit
# us with the v7 connector-detail dashboard — fixed at the source
# but invisible until a manual cp -r. Keeping the sync attached
# here makes that class of bug structurally impossible.
pycli: _bundle-data
	@command -v uv >/dev/null 2>&1 || { echo "uv not found — install from https://docs.astral.sh/uv/"; exit 1; }
	@find cli/ -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	uv sync --frozen --python 3.12

# Backward-compatible alias. `pycli` is already the complete local developer
# environment, so callers no longer need to choose between two venv shapes.
dev-pycli: pycli
	@echo ""
	@echo "Local developer environment is ready. Activate it with:"
	@echo "  source $(VENV)/bin/activate"

# ---------------------------------------------------------------------------
# Protobuf regeneration
# ---------------------------------------------------------------------------
# `proto` regenerates the Go stubs for the DefenseClaw ↔ AVC (Secure
# Client) contract, the private semantic guardrail facts, the vendored
# Tetragon API (third_party/tetragon) and the vendored Agent Substrate control
# API (third_party/substrate).
# Tool binaries are installed under .tools/bin so contributors do not
# need protoc-gen-go in their global $GOPATH/bin, and the versions
# are pinned to what the generated files were produced against.
# The generated .pb.go files are committed, so `make gateway` /
# `make build` never invoke `proto` — you only run it when the .proto
# changes.
PROTO_TOOLS_DIR := $(CURDIR)/.tools
PROTO_TOOLS_BIN := $(PROTO_TOOLS_DIR)/bin
PROTOC_GEN_GO_VERSION      := v1.36.6
PROTOC_GEN_GO_GRPC_VERSION := v1.5.1
# The Tetragon gRPC API (cilium/tetragon api/v1.7.1, Apache-2.0), vendored
# unmodified under third_party/tetragon for the Linux sensor helper. The
# upstream go_package is remapped so no github.com/cilium/tetragon module is
# imported; see third_party/tetragon/README.md for the provenance checks.
TETRAGON_PROTO_PKG := github.com/defenseclaw/defenseclaw/third_party/tetragon/api/v1/tetragon
TETRAGON_PROTOS := tetragon/bpf.proto tetragon/capabilities.proto tetragon/events.proto \
	tetragon/sensors.proto tetragon/tetragon.proto
TETRAGON_PROTO_M := $(foreach p,$(TETRAGON_PROTOS),M$(p)=$(TETRAGON_PROTO_PKG))
TETRAGON_PROTO_STUBS := $(addprefix third_party/tetragon/api/v1/,$(TETRAGON_PROTOS:.proto=.pb.go)) \
	third_party/tetragon/api/v1/tetragon/sensors_grpc.pb.go
# The Agent Substrate control API (agent-substrate/substrate v1.0.0,
# Apache-2.0), vendored unmodified under third_party/substrate for the
# Substrate controller. The upstream go_package is remapped so no
# go.ate.dev/substrate module is imported; see third_party/substrate/README.md.
SUBSTRATE_PROTO := api/ateapi/v1/ateapi.proto
SUBSTRATE_PROTO_M := M$(SUBSTRATE_PROTO)=github.com/defenseclaw/defenseclaw/third_party/substrate/api/ateapi/v1;ateapi
# The stubs are generated from a copy without upstream's custom options
# (extensions 50000 collide with the OpenShell SDK's optionsv1, GAP-0014);
# third_party/substrate/strip-options.awk documents the patch.
SUBSTRATE_PROTO_STAGE := $(PROTO_TOOLS_DIR)/substrate-proto
SUBSTRATE_PROTO_STUBS := third_party/substrate/api/ateapi/v1/ateapi.pb.go \
	third_party/substrate/api/ateapi/v1/ateapi_grpc.pb.go

proto-tools: _checkout-write-preflight
	@mkdir -p $(PROTO_TOOLS_BIN)
	@GOBIN=$(PROTO_TOOLS_BIN) go install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)
	@GOBIN=$(PROTO_TOOLS_BIN) go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)

proto: proto-tools
	@command -v protoc >/dev/null 2>&1 || { echo "protoc not found — brew install protobuf (or apt install protobuf-compiler)"; exit 1; }
	@cd proto/defenseclaw/secureclient/v1 && PATH="$(PROTO_TOOLS_BIN):$$PATH" protoc \
		--go_out=. --go_opt=paths=source_relative \
		--go-grpc_out=. --go-grpc_opt=paths=source_relative \
		secureclient.proto
	@cd internal/guardrail/semanticpb && PATH="$(PROTO_TOOLS_BIN):$$PATH" protoc \
		--go_out=. --go_opt=paths=source_relative \
		facts.proto
	@cd third_party/tetragon/api/v1 && PATH="$(PROTO_TOOLS_BIN):$$PATH" protoc \
		--go_out=. --go_opt=paths=source_relative $(addprefix --go_opt=,$(TETRAGON_PROTO_M)) \
		--go-grpc_out=. --go-grpc_opt=paths=source_relative $(addprefix --go-grpc_opt=,$(TETRAGON_PROTO_M)) \
		$(TETRAGON_PROTOS)
	@rm -rf $(SUBSTRATE_PROTO_STAGE) && mkdir -p $(dir $(SUBSTRATE_PROTO_STAGE)/$(SUBSTRATE_PROTO))
	@awk -f third_party/substrate/strip-options.awk third_party/substrate/$(SUBSTRATE_PROTO) \
		> $(SUBSTRATE_PROTO_STAGE)/$(SUBSTRATE_PROTO)
	@cd $(SUBSTRATE_PROTO_STAGE) && PATH="$(PROTO_TOOLS_BIN):$$PATH" protoc \
		--go_out=$(CURDIR)/third_party/substrate --go_opt=paths=source_relative --go_opt='$(SUBSTRATE_PROTO_M)' \
		--go-grpc_out=$(CURDIR)/third_party/substrate --go-grpc_opt=paths=source_relative --go-grpc_opt='$(SUBSTRATE_PROTO_M)' \
		$(SUBSTRATE_PROTO)
	@echo "Regenerated committed Go protobuf stubs"

proto-check: proto
	@git ls-files --error-unmatch -- \
		proto/defenseclaw/secureclient/v1/secureclient.pb.go \
		proto/defenseclaw/secureclient/v1/secureclient_grpc.pb.go \
		internal/guardrail/semanticpb/facts.pb.go \
		$(TETRAGON_PROTO_STUBS) $(SUBSTRATE_PROTO_STUBS) >/dev/null
	@git diff --exit-code -- \
		proto/defenseclaw/secureclient/v1/secureclient.pb.go \
		proto/defenseclaw/secureclient/v1/secureclient_grpc.pb.go \
		internal/guardrail/semanticpb/facts.pb.go \
		$(TETRAGON_PROTO_STUBS) $(SUBSTRATE_PROTO_STUBS)

gateway: _checkout-write-preflight sync-openclaw-extension
	go build $(GO_BUILD_FLAGS) -o $(GATEWAY)$(EXE) ./cmd/defenseclaw
	go build $(GO_BUILD_FLAGS) -o $(ACP_GUARD)$(EXE) ./cmd/defenseclaw-acp
ifneq ($(OS),Windows_NT)
	go build $(GO_BUILD_FLAGS) -o defenseclaw-hook-post ./cmd/defenseclaw-hook-post
endif
	$(if $(filter Windows_NT,$(OS)),go run ./internal/tools/windowsresources -target windows_amd64 -executable $(GATEWAY)$(EXE) -component gateway -version $(VERSION) -icon "$(CURDIR)/macos/DefenseClawMac/DefenseClawMac/Assets.xcassets/AppIcon.appiconset/icon_256.png",)
	$(if $(filter Windows_NT,$(OS)),go run ./internal/tools/windowsresources -target windows_amd64 -executable $(ACP_GUARD)$(EXE) -component acp-guard -version $(VERSION) -icon "$(CURDIR)/macos/DefenseClawMac/DefenseClawMac/Assets.xcassets/AppIcon.appiconset/icon_256.png",)
	@echo "Built $(GATEWAY)$(EXE)"
	@echo "Built $(ACP_GUARD)$(EXE)"
ifneq ($(OS),Windows_NT)
	@echo "Built defenseclaw-hook-post"
endif
	@echo "  Run with: ./$(GATEWAY)$(EXE)"
	@echo "  Check status: ./$(GATEWAY)$(EXE) status"
ifeq ($(OS),Windows_NT)
	go build -ldflags "-H=windowsgui -X main.version=$(VERSION)" -o $(HOOK_LAUNCHER).exe ./cmd/defenseclaw-hook
	go run ./internal/tools/windowsresources -target windows_amd64 -executable $(HOOK_LAUNCHER).exe -component hook -version $(VERSION) -icon "$(CURDIR)/macos/DefenseClawMac/DefenseClawMac/Assets.xcassets/AppIcon.appiconset/icon_256.png"
	@echo "Built $(HOOK_LAUNCHER).exe (Windows GUI subsystem)"
endif

# sync-openclaw-extension copies the runtime files of the DefenseClaw
# OpenClaw plugin into internal/gateway/connector/openclaw_extension so
# //go:embed picks them up at build time. Running it each build keeps the
# embedded tree in lockstep with extensions/defenseclaw/ — no separate
# install step required to enable inspection.
#
# The copy preserves the directory layout under dist/ (policy/,
# scanners/plugin_scanner/, etc.) because dist/index.js imports siblings
# by relative path. Flattening the tree silently breaks plugin load.
#
# Best-effort: a fresh clone has no extensions/defenseclaw/dist/index.js
# until `make plugin` runs. Forcing every gateway build to first run npm
# would block non-OpenClaw operators (zeptoclaw, codex, claude code)
# who don't need the plugin at all. Instead we drop a placeholder file
# so //go:embed has at least one entry (the tracked .placeholder is kept
# even after a sync, so a build leaves the checkout clean), and the
# OpenClaw connector finds no plugin entry at runtime and returns a clear error when
# `Setup` is called for OpenClaw without a built plugin. Operators who
# actually want OpenClaw run `make extensions` (or `make plugin`) first.
sync-openclaw-extension: _checkout-write-preflight
	@set -e; \
	embed_dir=$(OPENCLAW_EMBED_DIR); \
	plugin_dist=$(PLUGIN_DIR)/dist; \
	if [ ! -f "$$plugin_dist/index.js" ] && [ -f "$$embed_dir/dist/index.js" ]; then \
	  echo "  • OpenClaw extension dist/ not built — keeping the previously synced tree under $$embed_dir/"; \
	  exit 0; \
	fi; \
	mkdir -p "$$embed_dir"; \
	for entry in "$$embed_dir"/* "$$embed_dir"/.[!.]*; do \
	  [ -e "$$entry" ] || continue; \
	  [ "$${entry##*/}" = .placeholder ] || rm -rf "$$entry"; \
	done; \
	if [ ! -f "$$plugin_dist/index.js" ]; then \
	  [ -f "$$embed_dir/.placeholder" ] || printf '%s\n' \
	    "OpenClaw extension bundle is not present in this source checkout." \
	    > "$$embed_dir/.placeholder"; \
	  echo "  • OpenClaw extension dist/ not built — embedded a placeholder (run 'make extensions' to enable OpenClaw)"; \
	  exit 0; \
	fi; \
	mkdir -p "$$embed_dir/node_modules"; \
	cp $(PLUGIN_DIR)/package.json "$$embed_dir/"; \
	cp $(PLUGIN_DIR)/openclaw.plugin.json "$$embed_dir/"; \
	if command -v rsync >/dev/null 2>&1; then \
	  rsync -a \
	    --exclude='__tests__' --exclude='*.d.ts' --exclude='*.d.ts.map' --exclude='*.js.map' \
	    $(PLUGIN_DIR)/dist/ "$$embed_dir/dist/"; \
	else \
	  mkdir -p "$$embed_dir/dist"; \
	  embed_dist=$$(cd "$$embed_dir/dist" && pwd); \
	  (cd $(PLUGIN_DIR)/dist && find . -name "*.js" -not -path "*/__tests__/*" -print \
	    | while IFS= read -r f; do \
	        mkdir -p "$$embed_dist/$$(dirname "$$f")"; \
	        cp "$$f" "$$embed_dist/$$f"; \
	      done); \
	fi; \
	for dep in $(PLUGIN_RUNTIME_DEPS); do \
	  [ -d "$(PLUGIN_DIR)/node_modules/$$dep" ] || { \
	    echo "OpenClaw extension dependency $$dep is not installed under $(PLUGIN_DIR)/node_modules — run 'make plugin'" >&2; \
	    exit 1; }; \
	  cp -R "$(PLUGIN_DIR)/node_modules/$$dep" "$$embed_dir/node_modules/"; \
	done; \
	echo "  • Synced OpenClaw extension → $$embed_dir/"

# extensions — explicit, opt-in build of the OpenClaw TypeScript plugin
# followed by an embed sync. Only OpenClaw operators need this; the
# gateway itself builds without it (sync-openclaw-extension drops a
# placeholder that the OpenClaw connector detects at runtime). Use this
# target whenever you change anything under extensions/defenseclaw/ and
# want the change baked into the next gateway binary.
extensions: plugin sync-openclaw-extension
	@echo "  • OpenClaw extension is built and embedded — rebuild the gateway with 'make gateway'"

# The resource stamper runs on the build host. Make exports the command-line
# GOOS/GOARCH to the recipe, so a plain go run would compile it for the target
# and fail with exec format error on a Linux or macOS host.
HOST_GO_RUN := env -u GOOS -u GOARCH go run

gateway-cross: sync-openclaw-extension
	@test -n "$(GOOS)" -a -n "$(GOARCH)" || { echo "Usage: make gateway-cross GOOS=linux GOARCH=amd64"; exit 1; }
	@if [ "$(GOOS)" = "windows" ] && [ "$(GOARCH)" != "amd64" ]; then \
		echo "native Windows release resources currently certify only GOARCH=amd64" >&2; exit 1; \
	fi
	GOOS=$(GOOS) GOARCH=$(GOARCH) go build $(GO_BUILD_FLAGS) -o $(BINARY)-$(GOOS)-$(GOARCH) ./cmd/defenseclaw
	GOOS=$(GOOS) GOARCH=$(GOARCH) go build $(GO_BUILD_FLAGS) -o $(ACP_GUARD)-$(GOOS)-$(GOARCH)$(if $(filter windows,$(GOOS)),.exe,) ./cmd/defenseclaw-acp
	@if [ "$(GOOS)" = "windows" ]; then \
		$(HOST_GO_RUN) ./internal/tools/windowsresources -target windows_$(GOARCH) \
			-executable $(BINARY)-$(GOOS)-$(GOARCH) -component gateway -version $(VERSION) \
			-icon "$(CURDIR)/macos/DefenseClawMac/DefenseClawMac/Assets.xcassets/AppIcon.appiconset/icon_256.png"; \
		$(HOST_GO_RUN) ./internal/tools/windowsresources -target windows_$(GOARCH) \
			-executable $(ACP_GUARD)-$(GOOS)-$(GOARCH).exe -component acp-guard -version $(VERSION) \
			-icon "$(CURDIR)/macos/DefenseClawMac/DefenseClawMac/Assets.xcassets/AppIcon.appiconset/icon_256.png"; \
		GOOS=$(GOOS) GOARCH=$(GOARCH) go build \
			-ldflags "-H=windowsgui -X main.version=$(VERSION)" \
			-o $(HOOK_LAUNCHER)-$(GOOS)-$(GOARCH).exe ./cmd/defenseclaw-hook; \
		$(HOST_GO_RUN) ./internal/tools/windowsresources -target windows_$(GOARCH) \
			-executable $(HOOK_LAUNCHER)-$(GOOS)-$(GOARCH).exe -component hook -version $(VERSION) \
			-icon "$(CURDIR)/macos/DefenseClawMac/DefenseClawMac/Assets.xcassets/AppIcon.appiconset/icon_256.png"; \
	fi
	@echo "Built $(BINARY)-$(GOOS)-$(GOARCH)"
	@echo "Built $(ACP_GUARD)-$(GOOS)-$(GOARCH)$(if $(filter windows,$(GOOS)),.exe,)"

gateway-run: gateway
	./$(GATEWAY)$(EXE)

start: gateway
	@./scripts/start.sh $(ARGS)

plugin: _checkout-write-preflight
	@command -v npm >/dev/null 2>&1 || { echo "npm not found — install Node.js from https://nodejs.org/"; exit 1; }
	cp internal/configs/providers.json $(PLUGIN_DIR)/src/providers.json
	cp schemas/inspect-tool-request-limits.json $(PLUGIN_DIR)/src/inspect-tool-request-limits.json
	cd $(PLUGIN_DIR) && NODE_ENV=development npm ci --include=dev && npm run build
	@echo ""
	@echo "Built OpenClaw plugin → $(PLUGIN_DIR)/dist/"
	@echo "  Install with: make plugin-install"

amp-plugin-typecheck: _checkout-write-preflight
	cd scripts/amp-plugin-typecheck && npm ci --ignore-scripts --no-audit --no-fund
	cd scripts/amp-plugin-typecheck && npm test

# ---------------------------------------------------------------------------
# Individual install targets
# ---------------------------------------------------------------------------

# Source installs are developer tooling, not an alternate release upgrader.
# Refuse any release-managed or different-checkout installation before an
# installed entry point or gateway can be replaced.  A marker makes subsequent
# rebuilds from this exact checkout idempotent; the legacy exact CLI symlink
# check admits same-checkout installs made before the marker existed.
_checkout-write-preflight:
	@./scripts/refuse-sudo-user-checkout.sh "$(CURDIR)"

_source-install-preflight:
	@./scripts/source-install-preflight.sh check \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"

# `make all` is the explicit developer-machine activation workflow. It may
# adopt existing user state when the shared executable paths are empty, and it
# may rebuild paths already owned by this checkout. Foreign executables and
# ownership markers still fail closed. Direct install targets remain strict so
# they cannot become an alternate release upgrader.
_source-install-dev-preflight:
	@./scripts/source-install-preflight.sh dev-check \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"

# Developer-only publication used by `make all`.  Keep the dev modes literal
# here so ordinary install targets cannot inherit or opt into the reclaim path.
_source-dev-install: _source-install-dev-preflight
	@$(MAKE) --no-print-directory pycli
	@./scripts/source-install-preflight.sh dev-ensure-dir \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@./scripts/source-install-preflight.sh dev-publish-cli \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@if [ -x "$(CURDIR)/$(VENV_BIN)/litellm$(EXE)" ]; then \
		$(HOST_PYTHON) ./scripts/source-install-publish.py symlink \
			"$(CURDIR)/$(VENV_BIN)/litellm$(EXE)" "$(INSTALL_DIR)/litellm$(EXE)" || true; \
	fi
	@for tool in skill-scanner skill-scanner-api skill-scanner-pre-commit \
	             mcp-scanner mcp-scanner-api; do \
		src="$(CURDIR)/$(VENV_BIN)/$$tool$(EXE)"; \
		if [ -x "$$src" ]; then \
			$(HOST_PYTHON) ./scripts/source-install-publish.py symlink \
				"$$src" "$(INSTALL_DIR)/$$tool$(EXE)" || true; \
		fi; \
	done
	@$(MAKE) --no-print-directory gateway
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		/usr/bin/codesign -f -s - -i com.cisco.defenseclaw.gateway $(GATEWAY)$(EXE) || exit 1; \
	fi
ifeq ($(OS),Windows_NT)
	@# Windows lets a running gateway's file be renamed but keeps the process
	@# on the old copy, which this account then could not stop or restart
	@# (GAP-1784). Stop it before the swap; source-restart-gateway starts it.
	@if "$(INSTALL_DIR)/$(GATEWAY)$(EXE)" status >/dev/null 2>&1; then \
		echo "  Stopping the running gateway so this build can replace it (make all starts it again)"; \
		if ! "$(INSTALL_DIR)/$(GATEWAY)$(EXE)" stop >/dev/null 2>&1; then \
			echo "  Could not stop the running gateway; stop it with 'defenseclaw-gateway stop', then build again"; \
			exit 1; \
		fi; \
		touch "$(SOURCE_GATEWAY_STOPPED)"; \
	fi
endif
	@./scripts/source-install-preflight.sh dev-publish-gateway \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@./scripts/source-install-preflight.sh dev-publish-acp \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
ifneq ($(OS),Windows_NT)
	@./scripts/source-install-preflight.sh dev-publish-hook-post \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
endif
ifeq ($(OS),Windows_NT)
	@./scripts/source-install-preflight.sh dev-publish-hook \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
endif
	@./scripts/source-install-preflight.sh dev-claim \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@$(MAKE) --no-print-directory $(SOURCE_PLUGIN_INSTALL_TARGET)
	@echo ""
	@echo "All components installed:"
	@echo "  • Python CLI   → $(VENV_BIN)/defenseclaw$(EXE)  (activate with: source $(VENV_BIN)/activate)"
	@echo "  • Go gateway   → $(INSTALL_DIR)/$(GATEWAY)$(EXE)"
	@echo "  • ACP guard    → $(INSTALL_DIR)/$(ACP_GUARD)$(EXE)"
ifneq ($(OS),Windows_NT)
	@echo "  • Hook transport → $(INSTALL_DIR)/defenseclaw-hook-post"
endif
	$(if $(filter Windows_NT,$(OS)),@echo "  • Hook launcher → $(INSTALL_DIR)/$(HOOK_LAUNCHER).exe",)
	@if [ "$${CONNECTOR:-}" = "openclaw" ]; then \
		echo "  • OpenClaw plugin → ~/.defenseclaw/extensions/defenseclaw/"; \
	else \
		echo "  • OpenClaw plugin skipped (set CONNECTOR=openclaw to install it)"; \
	fi

cli-install: _source-install-preflight
	@$(MAKE) --no-print-directory pycli
	@./scripts/source-install-preflight.sh ensure-dir \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@./scripts/source-install-preflight.sh publish-cli \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@if [ -x "$(CURDIR)/$(VENV_BIN)/litellm$(EXE)" ]; then \
		$(HOST_PYTHON) ./scripts/source-install-publish.py symlink \
			"$(CURDIR)/$(VENV_BIN)/litellm$(EXE)" "$(INSTALL_DIR)/litellm$(EXE)" || true; \
	fi
	@# Expose the scanner entry points (skill-scanner, mcp-scanner,
	@# plus the -api / -pre-commit siblings) on PATH via the same
	@# ~/.local/bin symlink pattern we already use for the main CLI.
	@# Without these, a fresh `make all` leaves `defenseclaw doctor`
	@# reporting '[FAIL] Scanner: skill-scanner — not on PATH' because
	@# the binaries live in $(VENV)/bin but $(VENV)/bin is never on the
	@# operator's shell PATH by design. `|| true` keeps this optional
	@# so old venvs that somehow lack one of the entry points don't
	@# break install; the doctor check surfaces any real misses.
	@for tool in skill-scanner skill-scanner-api skill-scanner-pre-commit \
	             mcp-scanner mcp-scanner-api; do \
		src="$(CURDIR)/$(VENV_BIN)/$$tool$(EXE)"; \
		if [ -x "$$src" ]; then \
			$(HOST_PYTHON) ./scripts/source-install-publish.py symlink \
				"$$src" "$(INSTALL_DIR)/$$tool$(EXE)" || true; \
		fi; \
	done
	@echo "Installed defenseclaw CLI to $(INSTALL_DIR)"
	@if ! echo "$$PATH" | grep -q "$(INSTALL_DIR)"; then \
		echo ""; \
		echo "Add $(INSTALL_DIR) to your PATH:"; \
		echo "  export PATH=\"$(INSTALL_DIR):\$$PATH\""; \
	fi

gateway-install: _source-install-preflight cli-install
	@$(MAKE) --no-print-directory gateway
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		/usr/bin/codesign -f -s - -i com.cisco.defenseclaw.gateway $(GATEWAY)$(EXE) || exit 1; \
	fi
	@./scripts/source-install-preflight.sh publish-gateway \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@./scripts/source-install-preflight.sh publish-acp \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
ifneq ($(OS),Windows_NT)
	@./scripts/source-install-preflight.sh publish-hook-post \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
endif
ifeq ($(OS),Windows_NT)
	@./scripts/source-install-preflight.sh publish-hook \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
endif
	@./scripts/source-install-preflight.sh claim \
		"$(CURDIR)" "$(INSTALL_DIR)" "$(VENV_BIN)" \
		"defenseclaw$(EXE)" "$(GATEWAY)$(EXE)"
	@echo "Installed $(GATEWAY)$(EXE) to $(INSTALL_DIR)"
	@# On Unix, a running sidecar kept the old inode; tell the operator so
	@# they know a restart is needed to pick up the new build.
	@# Ask this account's gateway, not pgrep: `pgrep -f` matches this make
	@# invocation, and macOS truncates the name `pgrep -x` sees (GAP-1575).
	@if [ "$(OS)" != "Windows_NT" ] && "$(INSTALL_DIR)/$(GATEWAY)$(EXE)" status >/dev/null 2>&1; then \
		echo "  Gateway sidecar is running an older build — restart with:"; \
		echo "    $(INSTALL_DIR)/$(GATEWAY)$(EXE) restart"; \
	fi
	@if ! echo "$$PATH" | grep -q "$(INSTALL_DIR)"; then \
		echo ""; \
		echo "Add $(INSTALL_DIR) to your PATH:"; \
		echo "  export PATH=\"$(INSTALL_DIR):\$$PATH\""; \
	fi

plugin-install: _source-install-preflight gateway-install
	@$(MAKE) --no-print-directory plugin
	@if [ ! -f $(PLUGIN_DIR)/dist/index.js ]; then \
		echo "Plugin not built — run 'make plugin' first"; \
		exit 1; \
	fi
	@rm -rf $(DC_EXT_DIR)
	@mkdir -p $(DC_EXT_DIR)
	@cp $(PLUGIN_DIR)/package.json $(DC_EXT_DIR)/
	@test -f $(PLUGIN_DIR)/openclaw.plugin.json && cp $(PLUGIN_DIR)/openclaw.plugin.json $(DC_EXT_DIR)/ || true
	@cp -r $(PLUGIN_DIR)/dist $(DC_EXT_DIR)/
	@mkdir -p $(DC_EXT_DIR)/node_modules
	@for dep in $(PLUGIN_RUNTIME_DEPS); do \
		[ -d $(PLUGIN_DIR)/node_modules/$$dep ] || { \
			echo "OpenClaw extension dependency $$dep is not installed under $(PLUGIN_DIR)/node_modules — run 'make plugin'" >&2; \
			exit 1; }; \
		cp -r $(PLUGIN_DIR)/node_modules/$$dep $(DC_EXT_DIR)/node_modules/; \
	done
	@if [ -d $(OC_EXT_DIR) ]; then \
		rm -rf $(OC_EXT_DIR)/dist; \
		cp $(PLUGIN_DIR)/package.json $(OC_EXT_DIR)/; \
		test -f $(PLUGIN_DIR)/openclaw.plugin.json && cp $(PLUGIN_DIR)/openclaw.plugin.json $(OC_EXT_DIR)/ || true; \
		cp -r $(PLUGIN_DIR)/dist $(OC_EXT_DIR)/; \
		echo "Synced OpenClaw plugin to $(OC_EXT_DIR)"; \
	fi
	@echo "Installed OpenClaw plugin to $(DC_EXT_DIR)"
	@echo "  Run 'defenseclaw setup guardrail' to register with OpenClaw (first time only)"

# ---------------------------------------------------------------------------
# Test targets
# ---------------------------------------------------------------------------

test: cli-test gateway-test

cli-test: pycli
	$(VENV_BIN)/python$(EXE) -m pytest -n auto --dist=worksteal cli/tests -q

cli-test-cov: pycli
	$(VENV_BIN)/python$(EXE) -m pytest -n auto --dist=worksteal cli/tests/ -v --tb=short --cov=defenseclaw --cov-report=xml:coverage-py.xml

tui-test: pycli
	$(VENV_BIN)/python$(EXE) -m pytest -n auto --dist=worksteal cli/tests/tui -q

gateway-test: sync-openclaw-extension
	$(GO_SHARD_RUN) --package-dir internal/gateway -- \
		go test $(GO_RACE_FLAGS) -timeout $(GO_TEST_TIMEOUT) -v ./internal/gateway
	go test $(GO_RACE_FLAGS) -timeout $(GO_TEST_TIMEOUT) ./test/... -v

# connector-test runs internal/gateway/connector as GO_TEST_SHARDS parallel
# shards (scripts/go_test_shards.py, balanced like CI, every test exactly once),
# without -race. The package is about 9,000 test cases, most of them a rendered
# shell hook run in bash, and takes about 19 minutes (25 before GAP-2279) as one
# test binary on a quiet 64-CPU box and over 40 minutes on a loaded one. The
# hook tests run the real gateway binary: it is built once here and shared,
# linked to read an empty account home of its own (as the CI shard steps do),
# instead of once per shard. Each shard runs with GOMAXPROCS = the CPUs divided
# by the shard count (at least 2), so the shards together run no more hooks and
# parallel tests at once than one process would: a hook has a 3 s restart window
# and a 4 s answer window, and 8 shards of 64 parallel tests each on one box
# made a hook miss its window.
CONNECTOR_TEST_GATEWAY_DIR := $(abspath $(DIST_DIR))/connector-test-gateway
# CONNECTOR_TEST_FLAGS="$(GO_RACE_FLAGS)" runs the shards with -race.
CONNECTOR_TEST_FLAGS ?=
connector-test: sync-openclaw-extension
	rm -rf $(CONNECTOR_TEST_GATEWAY_DIR)
	mkdir -p $(CONNECTOR_TEST_GATEWAY_DIR)/account-home
	go build -ldflags "-X github.com/defenseclaw/defenseclaw/internal/hookcli.outageAccountHomeBake=$(CONNECTOR_TEST_GATEWAY_DIR)/account-home" \
		-o $(CONNECTOR_TEST_GATEWAY_DIR)/defenseclaw ./cmd/defenseclaw
	cpus=$$(getconf _NPROCESSORS_ONLN); per=$$(( (cpus + $(GO_TEST_SHARDS) - 1) / $(GO_TEST_SHARDS) )); [ "$$per" -ge 2 ] || per=2; \
	DC_TEST_NATIVE_GATEWAY=$(CONNECTOR_TEST_GATEWAY_DIR)/defenseclaw GOMAXPROCS=$$per $(GO_SHARD_RUN) --package-dir internal/gateway/connector -- \
		go test $(CONNECTOR_TEST_FLAGS) -count=1 -timeout $(GO_TEST_TIMEOUT) -v ./internal/gateway/connector

# packaging-macos-test runs the pure-bash unit tests for the macOS installer
# scripts under packaging/macos/. They don't touch /Library, sudo, or
# launchctl and are safe to run on any macOS or Linux dev host.
packaging-macos-test:
	packaging/macos/tests/run_tests.sh

# packaging-macos-bundle assembles a shippable folder + tarball containing
# the prebuilt gateway binary alongside the install / uninstall scripts.
# The bundle is fully self-contained — no repo tree required at install
# time. Layout:
#
#   defenseclaw-macos-$(VERSION)-$(GOOS)-$(GOARCH)/
#     defenseclaw                      (binary; installed as .../bin/defenseclaw-gateway)
#     install.sh                       (calls the binary next to it)
#     uninstall.sh
#     com.defenseclaw.gateway.plist    (installed to /Library/LaunchDaemons)
#     lib/installer_lib.sh
#     lib/scrub_agent_configs.py
#     README.md                        (short usage)
#
# Ships as dist/defenseclaw-macos-$(VERSION)-$(GOOS)-$(GOARCH).tar.gz.
#
# Overrides: GOOS/GOARCH cross-compile the gateway.
BUNDLE_GOOS  ?= darwin
# macOS release support is Apple Silicon only. Keep the bundle architecture
# fixed to arm64 so local packaging cannot accidentally recreate an unsupported
# Intel or universal release surface.
BUNDLE_GOARCH ?= arm64
BUNDLE_NAME  := defenseclaw-macos-$(VERSION)-$(BUNDLE_GOOS)-$(BUNDLE_GOARCH)
BUNDLE_DIR   := $(DIST_DIR)/$(BUNDLE_NAME)
# BUNDLE_LDFLAGS is passed to `go build -ldflags <value>` as a single
# argument (no shell re-parsing / eval).
# The commit and build time too: the bundle's gateway --version showed an
# unknown commit (#1249).
BUNDLE_LDFLAGS := -X main.version=$(VERSION) $(BUILD_INFO_LDFLAGS)
# BUNDLE_TAGS is the comma-separated `go build -tags` value applied to
# the packaged gateway binary. The macOS bundle ships as the managed
# distribution and pulls the managed cloud auth provider via
# internal/managed/cloudreg/provider_cisco.go. Override to "" only for
# local packaging tests where the private overlay isn't available; the
# resulting binary will fail-closed under managed_enterprise mode.
BUNDLE_TAGS  ?= cmid
# CMID_OVERLAY is the absolute (or repo-relative) path to the real
# cloudreg provider_cisco.go file — the one that imports the managed
# cloud auth module. The OSS working tree only ships a stub at that
# location so `go build`/`go test`/`go mod tidy` succeed in a clean
# environment with no private-registry access. Release builds pass
# CMID_OVERLAY=<path> plus CMID_VERSION=<pseudo-version>; the bundle
# script swaps the overlay in, `go get`s the pinned version, builds,
# then restores the stub from a snapshot whether the build succeeded or
# failed.
#
# Example (release):
#   make packaging-macos-bundle \
#     CMID_OVERLAY=/path/to/private/provider_cisco.go \
#     CMID_VERSION=v0.0.0-20260708144546-897b54f9678e
CMID_OVERLAY ?=
CMID_VERSION ?=

packaging-macos-bundle:
	@test "$(BUNDLE_GOARCH)" = "arm64" || { \
		echo "packaging-macos-bundle supports only BUNDLE_GOARCH=arm64" >&2; exit 1; \
	}
	@scripts/build-macos-bundle.sh \
	    "$(BUNDLE_GOOS)" \
	    "$(BUNDLE_GOARCH)" \
	    "$(BUNDLE_NAME)" \
	    "$(BUNDLE_DIR)" \
	    "$(DIST_DIR)" \
	    "$(VERSION)" \
	    "$(BUNDLE_LDFLAGS)" \
	    "$(BUNDLE_TAGS)" \
	    "$(CMID_OVERLAY)" \
	    "$(CMID_VERSION)"

# packaging-linux-enterprise builds the standalone managed-enterprise
# payload tarball and the defenseclaw-enterprise .deb/.rpm for linux
# amd64/arm64 with a local GoReleaser snapshot (into dist/). Packages are
# unsigned unless NFPM_GPG_KEY_FILE (and NFPM_PASSPHRASE) are set.
packaging-linux-enterprise:
	@command -v goreleaser >/dev/null || { echo "packaging-linux-enterprise needs goreleaser v2" >&2; exit 1; }
	goreleaser release --snapshot --clean --skip=sbom,sign,publish,validate

# packaging-macos-enterprise builds the standalone managed-enterprise
# installer package dist/defenseclaw-enterprise-$(VERSION)-darwin-arm64.pkg.
# Unsigned unless MACOS_APP_SIGN_IDENTITY / MACOS_INSTALLER_SIGN_IDENTITY
# are set; see scripts/build-macos-enterprise-pkg.sh.
packaging-macos-enterprise:
	@GIT_COMMIT="$(GIT_COMMIT)" BUILD_DATE="$(BUILD_DATE)" scripts/build-macos-enterprise-pkg.sh --version "$(VERSION)" --dist-dir "$(DIST_DIR)"

# The managed-enterprise Windows build is split so a macOS release box (which
# has SSH access to cisco-aispg/ai-common) prepares the -tags cmid gateway
# zip, and a Windows tester (which typically does not) only runs the OSS
# installer flow against that zip.
#
# packaging-windows-managed-gateway-zip (macOS / Linux / Windows-with-bash):
#   Clones ai-common at $(WINDOWS_MANAGED_REF), applies the cloudreg overlay,
#   pins the ai-common/cmid pseudo-version, cross-builds defenseclaw.exe +
#   defenseclaw-hook.exe with -tags cmid, stamps VERSIONINFO / icon on both,
#   and packages them into $(DIST_DIR)/defenseclaw-$(VERSION)-windows-amd64.zip
#   alongside a gateway-source-commit.txt sidecar. Restores the OSS working
#   tree on exit.
#
# The prior name was `packaging-managed-windows-bundle`, which differed from
# `packaging-windows-managed-bundle` (the Windows-only enterprise-installer
# build) only by word order — an operator transposing the words ran the
# wrong step, and the mistake only surfaced after the script started.
# The prior name is retained below as a deprecated alias.
WINDOWS_MANAGED_REF ?= develop
packaging-windows-managed-gateway-zip:
	@packaging/scripts/build-managed-windows-bundle.sh \
	    --ref "$(WINDOWS_MANAGED_REF)" \
	    --version "$(VERSION)" \
	    --dist-dir "$(DIST_DIR)"

# Deprecated alias — remove in a future cleanup pass once release runbooks
# are updated. Use `packaging-windows-managed-gateway-zip` instead.
packaging-managed-windows-bundle: packaging-windows-managed-gateway-zip
	@echo 'note: `packaging-managed-windows-bundle` is deprecated; use `packaging-windows-managed-gateway-zip`.'

# packaging-windows-enterprise-installer:
#   Local self-serve unsigned developer build. Under the AVC-approved
#   Windows managed_enterprise handoff, a signed Setup EXE is
#   produced only by AVC's pipeline consuming a build kit; DefenseClaw-
#   side runs are always unsigned. This target invokes the extended
#   bundler with --allow-unsigned, which emits the kit AND runs
#   assemble.sh inline to produce a runnable
#   DefenseClawSetup-Enterprise-x64.exe under
#   dist/windows-enterprise-buildkit-<version>-unsigned/out/.
#
# Prereqs (macOS/Linux — the retired on-Windows-box flow no longer
# runs; AVC does the signing round trips):
#   - bash, git, go, zip on PATH.
#   - Access to cisco-aispg/ai-common at $WINDOWS_MANAGED_REF for the
#     private CMID overlay (or --ai-common-dir pointing at an existing
#     checkout).
#   - Local git HEAD == the DefenseClaw commit whose bytes you want
#     stamped into the artefact (the bundler embeds HEAD as
#     main.commit and refuses drift).
#
# For a signed release artefact, use `packaging-windows-avc-buildkit`
# below to emit the kit and hand it to AVC.
packaging-windows-enterprise-installer:
	@packaging/scripts/build-managed-windows-bundle.sh \
	    --ref "$(WINDOWS_MANAGED_REF)" \
	    --version "$(VERSION)" \
	    --dist-dir "$(DIST_DIR)" \
	    --allow-unsigned

# packaging-windows-avc-buildkit:
#   Alias for `packaging-windows-managed-gateway-zip` — both invoke the
#   same bundler, which emits BOTH the legacy gateway zip AND the
#   AVC-facing build kit at
#   $(DIST_DIR)/windows-enterprise-buildkit-<version>/ on the same run.
#   The alias exists so release runbooks that grep for the intent
#   ("build the AVC kit") find a matching target. Hand the kit to AVC
#   per docs/WINDOWS-AVC-PACKAGING-HANDOFF.md; AVC signs the inner
#   payload, runs the shipped assemble.sh, and signs the outer Setup
#   EXE.
packaging-windows-avc-buildkit: packaging-windows-managed-gateway-zip

# Deprecated alias — remove once release runbooks are updated to use
# `packaging-windows-avc-buildkit` (the AVC-facing kit target) or
# `packaging-windows-enterprise-installer` (the local unsigned dev
# build).
packaging-windows-managed-bundle: packaging-windows-avc-buildkit
	@echo 'note: `packaging-windows-managed-bundle` is deprecated; use `packaging-windows-avc-buildkit` (for the AVC kit) or `packaging-windows-enterprise-installer` (for a local unsigned dev build).'

# Native SwiftUI companion-app checks and release packaging. The release target
# builds a runtime-bearing drag-to-Applications DMG plus an app-only self-update
# zip. Both are ad-hoc signed by default; scripts/build-macos-app-release.sh
# switches to Developer ID signing/notarization when credentials are present.
macos-app-license-check:
	python3 scripts/macos_license_headers.py

macos-app-upstream-check:
	python3 scripts/check-macos-upstream.py

macos-app-build: macos-app-license-check
	xcodebuild \
	    -project macos/DefenseClawMac/DefenseClawMac.xcodeproj \
	    -scheme DefenseClawMac \
	    -configuration Release \
	    -destination 'generic/platform=macOS' \
	    -derivedDataPath build/macos-app/DerivedData \
	    ARCHS=arm64 ONLY_ACTIVE_ARCH=YES \
	    MARKETING_VERSION="$(VERSION)" \
	    CODE_SIGNING_ALLOWED=NO \
	    build

macos-app-test-scripts:
	python3 scripts/sync-macos-command-registry.py --check
	macos/DefenseClawMac/script/test_ai_discovery_actions.sh
	macos/DefenseClawMac/script/test_ai_model_discovery.sh
	macos/DefenseClawMac/script/test_ai_runtime_models.sh
	macos/DefenseClawMac/script/test_alert_queue_projection.sh
	macos/DefenseClawMac/script/test_app_state_signal_safety.sh
	macos/DefenseClawMac/script/test_canonical_event_history.sh
	macos/DefenseClawMac/script/test_catalog_action_safety.sh
	macos/DefenseClawMac/script/test_cli_cancellation.sh
	macos/DefenseClawMac/script/test_config_editor_contracts.sh
	macos/DefenseClawMac/script/test_connector_inventory_compatibility.sh
	macos/DefenseClawMac/script/test_connector_onboarding.sh
	macos/DefenseClawMac/script/test_cowork_status.sh
	macos/DefenseClawMac/script/test_first_run_connector_selection.sh
	macos/DefenseClawMac/script/test_gateway_admin_helper.sh
	macos/DefenseClawMac/script/test_gateway_administrator.sh
	macos/DefenseClawMac/script/test_gateway_auto_start.sh
	macos/DefenseClawMac/script/test_inspector_layout_policy.sh
	macos/DefenseClawMac/script/test_installation_context.sh
	macos/DefenseClawMac/script/test_inventory_capability_warnings.sh
	macos/DefenseClawMac/script/test_local_model_discovery.sh
	macos/DefenseClawMac/script/test_main_window_lifecycle.sh
	macos/DefenseClawMac/script/test_numeric_safety.sh
	macos/DefenseClawMac/script/test_operator_asset_lists.sh
	macos/DefenseClawMac/script/test_operator_surface_guards.sh
	macos/DefenseClawMac/script/test_output_safety.sh
	macos/DefenseClawMac/script/test_overview_read_only_guidance.sh
	macos/DefenseClawMac/script/test_panel_registry.sh
	macos/DefenseClawMac/script/test_policy_models.sh
	macos/DefenseClawMac/script/test_redaction_commands.sh
	macos/DefenseClawMac/script/test_resource_boundaries.sh
	macos/DefenseClawMac/script/test_runtime_1010_features.sh
	macos/DefenseClawMac/script/test_runtime_contract_surfaces.sh
	macos/DefenseClawMac/script/test_sandbox_inspection.sh
	macos/DefenseClawMac/script/test_sandbox_models.sh
	macos/DefenseClawMac/script/test_sandbox_vault.sh
	macos/DefenseClawMac/script/test_secret_file_safety.sh
	macos/DefenseClawMac/script/test_setup_definitions_parity.sh
	macos/DefenseClawMac/script/test_structured_detail_parser.sh
	macos/DefenseClawMac/script/test_toolbar_help.sh
	macos/DefenseClawMac/script/test_update_checker_verification.sh

macos-app-test: macos-app-test-scripts
	$(MAKE) macos-app-build

macos-app-release: macos-app-license-check
	scripts/build-macos-app-release.sh "$(VERSION)" "$(DIST_DIR)"

macos-app-release-verify:
	scripts/verify-macos-app-release.sh "$(VERSION)" "$(DIST_DIR)"

# security-suite-test runs the deterministic security + PII coverage suite
# (structured tool calls + regex + stubbed LLM judge) and severity benchmark.
# No LLM key or running gateway required; this is the CI-safe tier and is
# also covered by `make gateway-test`.
security-suite-test:
	go test ./internal/gateway/ -run 'TestSecuritySuiteToolCall|TestSecuritySuiteRegex|TestSecuritySuiteJudge|TestSeverityBenchmark' -count=1 -v

# security-suite-eval scores the judge corpus against a live model and runs
# the full eval corpus. Requires DEFENSECLAW_LLM_KEY. Not run in CI.
security-suite-eval:
	GUARDRAIL_BENCHMARK_LLM=1 go test ./internal/gateway/ -run '^(TestSecuritySuiteJudge|TestEvalInjectionJudge|TestEvalPIIJudge|TestEvalExfilJudge|TestEvalToolInjectionJudge)$$' -count=1 -timeout 120m -v

# contextual-judge-test validates sampling and value-free combined scoring.
# Live production-path model runs remain opt-in; see benchmarks/llm_judge/.
contextual-judge-test:
	python3 -m unittest \
		benchmarks.scripts.test_benchmark_prepare_contextual_judge \
		benchmarks.scripts.test_benchmark_add_terminalbench_context \
		benchmarks.scripts.test_benchmark_score_contextual_judge

go-test-cov: sync-openclaw-extension
	@rm -f coverage-go-*.out
	go test $(GO_RACE_FLAGS) -count=1 -timeout $(GO_TEST_TIMEOUT) -coverprofile=coverage-go-other.out \
		$$(go list ./... | grep -Ev "^github.com/defenseclaw/defenseclaw/internal/(audit|gateway)$$")
	$(GO_SHARD_RUN) --package-dir internal/gateway -- go test $(GO_RACE_FLAGS) -count=1 \
		-timeout $(GO_TEST_TIMEOUT) -coverprofile=coverage-go-gateway-{shard}.out ./internal/gateway
	$(GO_SHARD_RUN) --package-dir internal/audit -- go test $(GO_RACE_FLAGS) -count=1 \
		-timeout $(GO_TEST_TIMEOUT) -coverprofile=coverage-go-audit-{shard}.out ./internal/audit
	$(HOST_PYTHON) scripts/merge_go_coverage.py --output coverage.out coverage-go-*.out
	@rm -f coverage-go-*.out

CONNECTOR_MATRIX_RUN := Connector|Hook|CodeGuard|Telemetry|OTLP|AgentHook|Mode|Setup|Teardown|Capability|Matrix
# The connector package alone runs about 24 minutes of the matrix on a hosted
# runner, so CI splits it to stay inside the 20-minute job budget:
# CONNECTOR_MATRIX_PART= packages runs the other packages and the Python
# matrix, and 0 .. N-1 run that part of the matrix tests of the connector
# package (N = CONNECTOR_MATRIX_CONNECTOR_PARTS). The parts are balanced on
# go-linux-connector-matrix.json, the times of this run (no -race). go-linux.json
# holds the -race times of the remaining-package shards; the shell-hook tests
# wait on the scripts they spawn, so without -race they are most of the run,
# and balanced on those times one part ran more than twice as long as the
# others (GAP-0834). The default, all, runs everything in one go test.
# gateway-0 .. gateway-M-1 run that part of the matrix tests of
# internal/gateway (M = CONNECTOR_MATRIX_GATEWAY_PARTS): about 600 s of
# tests that left the packages part at 950 s of its 1,200 s job (PR #1456).
# They run only the test files go list builds here, and go_test_report.py
# fails the part when a selected test reported no result.
CONNECTOR_MATRIX_PART ?= all
CONNECTOR_MATRIX_CONNECTOR_PARTS ?= 4
CONNECTOR_MATRIX_GATEWAY_PARTS ?= 4

connector-matrix-test: go-connector-matrix-test $(if $(filter all packages,$(CONNECTOR_MATRIX_PART)),py-connector-matrix-test)

# The gateway parts pipe go test into go_test_report.py; pipefail keeps
# go test's status (dash, the /bin/sh of Ubuntu, has no pipefail).
go-connector-matrix-test: SHELL := bash
go-connector-matrix-test: .SHELLFLAGS := -o pipefail -c
go-connector-matrix-test: sync-openclaw-extension
ifeq ($(CONNECTOR_MATRIX_PART),all)
	go test -count=1 -timeout $(GO_TEST_TIMEOUT) \
		./internal/cli \
		./internal/config \
		./internal/gateway \
		./internal/gateway/connector \
		./test/e2e \
		-run '$(CONNECTOR_MATRIX_RUN)'
else ifeq ($(CONNECTOR_MATRIX_PART),packages)
	go test -count=1 -timeout $(GO_TEST_TIMEOUT) \
		./internal/cli \
		./internal/config \
		./test/e2e \
		-run '$(CONNECTOR_MATRIX_RUN)'
else ifneq ($(filter gateway-%,$(CONNECTOR_MATRIX_PART)),)
	run="$$($(HOST_PYTHON) scripts/go_test_shards.py --package-dir internal/gateway --built-files \
		--match '$(CONNECTOR_MATRIX_RUN)' --timings scripts/test-timings/go-linux-connector-matrix.json \
		--shard-count $(CONNECTOR_MATRIX_GATEWAY_PARTS) --shard-index $(patsubst gateway-%,%,$(CONNECTOR_MATRIX_PART)))" && \
		go test -json -count=1 -timeout $(GO_TEST_TIMEOUT) ./internal/gateway -run "$$run" 2>&1 | \
		$(HOST_PYTHON) scripts/go_test_report.py --annotate "connector matrix $(CONNECTOR_MATRIX_PART) failed" --expect-run "$$run"
else
	run="$$($(HOST_PYTHON) scripts/go_test_shards.py --package-dir internal/gateway/connector --built-files \
		--match '$(CONNECTOR_MATRIX_RUN)' --timings scripts/test-timings/go-linux-connector-matrix.json \
		--shard-count $(CONNECTOR_MATRIX_CONNECTOR_PARTS) --shard-index $(CONNECTOR_MATRIX_PART))" && \
		go test -json -count=1 -timeout $(GO_TEST_TIMEOUT) ./internal/gateway/connector -run "$$run" 2>&1 | \
		$(HOST_PYTHON) scripts/go_test_report.py --annotate "connector matrix part $(CONNECTOR_MATRIX_PART) failed" --expect-run "$$run"
endif

py-connector-matrix-test: pycli
	$(VENV_BIN)/python$(EXE) -m pytest -q \
		cli/tests/test_agent_discovery.py \
		cli/tests/test_cmd_guardrail_matrix.py \
		cli/tests/test_cmd_init.py \
		cli/tests/test_codeguard_opt_in.py \
		cli/tests/test_connector_mcp_writers.py \
		cli/tests/test_connector_paths.py \
		cli/tests/test_install_smoke.py \
		cli/tests/test_legacy_connector.py \
		cli/tests/test_retired_connector_names.py \
		cli/tests/test_scan_ux_connector_matrix.py

ts-test:
	cp internal/configs/providers.json $(PLUGIN_DIR)/src/providers.json
	cp schemas/inspect-tool-request-limits.json $(PLUGIN_DIR)/src/inspect-tool-request-limits.json
	cd $(PLUGIN_DIR) && \
		if [ ! -x node_modules/.bin/vitest ]; then \
			NODE_ENV=development npm ci --include=dev; \
		fi && \
		npx --no-install vitest run

rego-test:
	PATH="$(GOBIN):$(PATH)" opa test policies/rego/ -v

test-verbose: pycli
	$(VENV_BIN)/python$(EXE) -m unittest discover -s cli/tests -v --failfast

test-file: pycli
	@test -n "$(FILE)" || { echo "Usage: make test-file FILE=test_config"; exit 1; }
	$(VENV_BIN)/python$(EXE) -m unittest cli.tests.$(FILE) -v

# ---------------------------------------------------------------------------
# v7 parity gates — prevent drift between Go (source of truth),
# Python, and JSON schemas. Adding a new audit action / error code
# / schema? Run `make check` locally before pushing; CI runs this
# too and will fail the build on drift.
# ---------------------------------------------------------------------------

check: check-v7 check-sandbox-key-names check-observability-v8-hard-cut check-grafana-dashboards check-provider-coverage check-llm-catalog check-guardrail-catalog check-catalogs check-opencode-plugins skill-check check-managed-paths

# The dependency-free v2 adapter is inlined into both shipped bridges.
check-opencode-plugins:
	$(HOST_PYTHON) scripts/generate_opencode_plugins.py --check

check-v7: check-audit-actions check-audit-no-raw-literals check-error-codes check-schemas
	@echo "check-v7: all parity gates passed."

check-audit-actions: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_audit_actions.py

check-audit-no-raw-literals: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_audit_no_raw_literals.py

check-error-codes: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_error_codes.py

check-schemas: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_schemas.py

# config_version 10: text names sandbox.* keys, not their config_version 9 openshell.* paths.
check-sandbox-key-names: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_sandbox_key_names.py

telemetry-generate: pycli
	@$(VENV_BIN)/python$(EXE) scripts/generate_telemetry_registry.py --write

telemetry-check: pycli
	@$(VENV_BIN)/python$(EXE) scripts/generate_telemetry_registry.py --check

generate-guardrail-catalog:
	@go run ./cmd/generate-guardrail-catalog

check-guardrail-catalog:
	@go run ./cmd/generate-guardrail-catalog --check

# The settings and rules catalogs a management console ingests per release
# (schemas/config/catalog/), generated from the config schema, the shipped rule
# packs and the gateway's rule registries. After a release, record the keys
# and enum values in its schema: go run ./cmd/generate-config-catalogs --record-release X.Y.Z --schema RELEASE_SCHEMA.json
catalogs:
	@go run ./cmd/generate-config-catalogs

check-catalogs:
	@go run ./cmd/generate-config-catalogs --check

# skill-check verifies that every path, make target, @sym: symbol and go test
# pattern cited by the defenseclaw-develop skill still exists and that the skill
# files are within their size limits. Standard-library Python and git only; no
# network.
skill-check: pycli
	@$(VENV_BIN)/python$(EXE) .claude/skills/defenseclaw-develop/scripts/check_skill_fresh.py

# check-managed-paths verifies that .github/managed-paths.txt (the paths whose
# change runs the managed-mode CI) has no stale entry and covers
# every tracked path that looks managed. Standard-library Python and git only.
check-managed-paths: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_managed_paths.py

# Semantic hard-cut gate: v7 may remain only inside the explicit
# upgrade/recovery boundaries. It checks forbidden ownership paths and
# patterns, not fragile repository-wide inventory totals.
check-observability-v8-hard-cut: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_observability_v8_hard_cut.py

check-grafana-dashboards: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_grafana_dashboards.py --require-packaged

# check-provider-coverage runs the shared test/testdata/llm-endpoints.json
# corpus through both the Go shape detector (provider_coverage_test.go)
# and the TS interceptor (provider-coverage.test.ts). A drift between
# the two sides — e.g. a new provider added to providers.json but
# never exercised — would be the exact "silent bypass" failure mode
# Layer 4 of the robust-guardrail plan is designed to surface.
check-provider-coverage: sync-openclaw-extension
	@echo "==> provider coverage (Go)"
	@go test ./internal/gateway -run TestProviderCoverageCorpus -count=1
	@echo "==> provider coverage (TS)"
	cp internal/configs/providers.json $(PLUGIN_DIR)/src/providers.json
	cp schemas/inspect-tool-request-limits.json $(PLUGIN_DIR)/src/inspect-tool-request-limits.json
	cd $(PLUGIN_DIR) && \
		if [ ! -x node_modules/.bin/vitest ]; then \
			NODE_ENV=development npm ci --include=dev; \
		fi && \
		npx --prefer-offline --no-install vitest run src/__tests__/provider-coverage.test.ts
	@echo "check-provider-coverage: corpus is in sync across Go + TS."

# check-llm-catalog cross-references the suggested model ids in
# bundles/llm/model_catalog.json against LiteLLM's registry, failing on ids
# LiteLLM no longer knows or has marked deprecated. The curated catalog
# carries provider/auth/region metadata LiteLLM does not model (so it stays
# hand-maintained), but the model list still rots as providers ship and
# retire models.
#
# check-llm-catalog is the hermetic PR gate: the registry snapshot bundled
# in the locked litellm wheel, judged as of GATE_AS_OF in the script, so an
# upstream deprecation date passing cannot fail unrelated PRs.
# check-llm-catalog-live is the drift radar (upstream registry, today's
# date), run on a schedule by .github/workflows/llm-catalog-radar.yml.
check-llm-catalog: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_llm_catalog.py

check-llm-catalog-live: pycli
	@$(VENV_BIN)/python$(EXE) scripts/check_llm_catalog.py --live

# ---------------------------------------------------------------------------
# Lint targets
# ---------------------------------------------------------------------------

lint: py-lint go-lint go-mod-no-toolchain repro-flags-parity assemble-parity bloat-guardrails
	$(VENV_BIN)/python$(EXE) -m py_compile cli/defenseclaw/main.py

# go-mod-no-toolchain refuses a `toolchain` directive in go.mod so the
# managed-enterprise / AVC reproducibility pin (GOTOOLCHAIN in
# packaging/scripts/lib/repro-flags.{sh,ps1}) cannot silently leak into
# OSS builds.
go-mod-no-toolchain:
	@scripts/check-go-mod-no-toolchain.sh

bloat-guardrails:
	@python3 scripts/check_bloat_guardrails.py

# check-quiet-startup builds the shipped binaries with this host's Go and runs
# a no-op command of each (name:package:argument). None may exit non-zero or
# write to stderr: a dependency that warns at start-up, such as sonic's "only
# supports go1.x ... will fallback to encoding/json" when the toolchain is newer
# than the pinned sonic release supports, reaches admin and MDM output and the
# hook-error text agents show their users.
QUIET_STARTUP_COMMANDS := \
	defenseclaw-gateway:./cmd/defenseclaw:--version \
	defenseclaw-hook:./cmd/defenseclaw-hook:--version-json \
	defenseclaw-sensor-helper:./cmd/defenseclaw-sensor-helper:--version

check-quiet-startup:
	@set -e; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; status=0; \
	for spec in $(QUIET_STARTUP_COMMANDS); do \
		name=$${spec%%:*}; rest=$${spec#*:}; package=$${rest%%:*}; argument=$${rest#*:}; \
		go build -o "$$dir/$$name$(EXE)" "$$package"; \
		rc=0; HOME="$$dir/home" "$$dir/$$name$(EXE)" $$argument >"$$dir/stdout" 2>"$$dir/stderr" || rc=$$?; \
		if [ "$$rc" -ne 0 ]; then echo "$$name $$argument exited $$rc" >&2; status=1; fi; \
		if [ -s "$$dir/stderr" ]; then \
			echo "$$name $$argument wrote to stderr:" >&2; sed 's/^/  /' "$$dir/stderr" >&2; status=1; \
		fi; \
	done; \
	if [ "$$status" -eq 0 ]; then \
		echo "no start-up output on stderr ($$(go env GOVERSION) $$(go env GOOS)/$$(go env GOARCH)): $(QUIET_STARTUP_COMMANDS)"; \
	fi; \
	exit "$$status"

# repro-flags-parity refuses drift between the bash and pwsh copies of
# repro-flags.* — both files must ship the same fixed env exports and
# the same required-env list, or the byte-identical outer Setup EXE
# contract that the AVC handoff depends on quietly breaks.
repro-flags-parity:
	@scripts/check-repro-flags-parity.sh

# assemble-parity refuses drift between the bash and pwsh copies of
# assemble.* — both files must ship the same stage sequence, expected
# payload filenames, and emitter subcommand set, or a kit built with
# --script-host pwsh could silently diverge from --script-host bash.
assemble-parity:
	@scripts/check-assemble-parity.sh

py-lint: pycli
	@# Two runs, not one with both paths: ruff 0.15 given both roots stops honouring
	@# .gitignore for the _bundle-data copy under cli/defenseclaw/_data (pycli stages it),
	@# and reports 2 findings in the copied splunk exporter (GAP-1259).
	$(RUFF) check cli/defenseclaw/
	$(RUFF) check cli/tests/
	@# The S7 benchmark tooling is linted too (GAP-1578): it was outside every lint run and drifted to 919 findings.
	$(RUFF) check benchmarks/s7/
	$(RUFF) format --check benchmarks/s7/

go-lint: go-vet
	@$(MAKE) --no-print-directory go-lint-analyzers

# gofmt and go vet, the first half of go-lint. CI runs it as its own job
# (Go Lint (go vet)) beside go-lint-analyzers, behind the Go Lint check.
go-vet: sync-openclaw-extension
	@# gofmt drift is the #1 review comment on every PR, so fail fast
	@# on it before running the heavier analyzers.
	@unformatted=$$(gofmt -l $$(git ls-files '*.go') 2>/dev/null); \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt: the following files are not formatted:"; \
		echo "$$unformatted" | sed 's/^/  /'; \
		echo "Run 'gofmt -w \$$(git ls-files '*.go')' to fix."; \
		exit 1; \
	fi
	go vet ./...
	@# The live Claude Code run-config test is behind a build tag, so
	@# `go vet ./...` does not compile it; vet it here so it cannot rot (GAP-0280).
	go vet -tags openshell_integration ./internal/sandbox/openshell/image/

# golangci-lint $(GOLANGCI_LINT_VERSION) on the lines changed since the merge
# base with $(GOLANGCI_LINT_BASE). A missing linter fails the gate. The one
# documented skip is a Go toolchain newer than the pinned golangci-lint
# supports: `go vet ./...` (make go-vet, which go-lint runs first) is then
# the Go lint.
go-lint-analyzers:
	@base='$(GOLANGCI_LINT_BASE)'; flags=""; \
	if [ -n "$$base" ]; then \
		mb=$$(git merge-base HEAD "$$base" 2>/dev/null) || { \
			echo "go-lint: no merge base with $$base. Fetch it (git fetch origin main) or run with GOLANGCI_LINT_BASE= to lint the whole tree."; \
			exit 2; \
		}; \
		flags="--new-from-rev=$$mb"; \
	fi; \
	tmp=$$(mktemp); \
	status=0; \
	$(GOLANGCI_LINT) run $$flags >"$$tmp" 2>&1 || status=$$?; \
	cat "$$tmp"; \
	if [ $$status -ne 0 ] && grep -qE "used to build golangci-lint is lower than the targeted Go version|package requires newer Go version" "$$tmp"; then \
		echo "golangci-lint $(GOLANGCI_LINT_VERSION) does not support this Go toolchain yet; 'go vet ./...' (make go-vet) is the Go lint for this run."; \
		status=0; \
	fi; \
	rm -f "$$tmp"; \
	exit $$status

# ---------------------------------------------------------------------------
# Distribution targets — build release artifacts into dist/
# ---------------------------------------------------------------------------

dist: dist-cli dist-gateway dist-installers dist-requirements dist-checksums
	@echo ""
	@echo "Release-shaped assets in $(DIST_DIR)/ (install with scripts/install.sh --local $(DIST_DIR)):"
	@ls -lh $(DIST_DIR)/
	@echo ""
	@echo "Cut a release from main (Actions -> Release -> Run workflow), or:"
	@echo "  gh workflow run release.yaml --repo cisco-ai-defense/defenseclaw --ref main -f version=X.Y.Z"

_stage-extension-fingerprint: plugin
	@mkdir -p $(dir $(EXTENSION_FINGERPRINT))
	"$(BOOTSTRAP_PYTHON)" scripts/extension_runtime_fingerprint.py stage \
		--source $(PLUGIN_DIR) \
		--output $(EXTENSION_FINGERPRINT)

dist-cli: _bundle-data _stage-extension-fingerprint dist-fleet-assets
	@mkdir -p $(DIST_DIR)
	@rm -rf build cli/*.egg-info
	@find cli/ -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	uv build --wheel --out-dir $(DIST_DIR)

dist-fleet-assets:
	@mkdir -p $(DIST_DIR)
	tar -czf "$(DIST_DIR)/defenseclaw-fleet-assets.tar.gz" -C . \
		edge-connector docs-site/content/docs/edge-connector/policies.mdx \
		bundles/local_observability_stack/docker-compose.fleet.yml \
		bundles/local_observability_stack/prometheus/examples/fleet.yml \
		bundles/local_observability_stack/grafana/dashboards/defenseclaw-fleet.json

_bundle-data: _checkout-write-preflight
	@rm -rf cli/defenseclaw/_data/policies/rego
	@mkdir -p cli/defenseclaw/_data/policies/rego
	@mkdir -p cli/defenseclaw/_data/policies/guardrail
	@mkdir -p cli/defenseclaw/_data/envvars
	@mkdir -p cli/defenseclaw/_data/skills
	@# Fleet sources are a separate opt-in release asset, never wheel data.
	@rm -rf cli/defenseclaw/_data/edge-connector
	@mkdir -p cli/defenseclaw/_data/splunk_local_bridge
	@mkdir -p cli/defenseclaw/_data/local_observability_stack
	@mkdir -p cli/defenseclaw/_data/llm
	@mkdir -p cli/defenseclaw/_data/pricing
	@mkdir -p cli/defenseclaw/_data/config/v8
	@rm -rf cli/defenseclaw/_data/telemetry/v8
	@mkdir -p cli/defenseclaw/_data/telemetry/v8
	@rm -rf cli/defenseclaw/_data/policies/guardrail/default
	@rm -rf cli/defenseclaw/_data/policies/guardrail/strict
	@rm -rf cli/defenseclaw/_data/policies/guardrail/permissive
	@rm -rf cli/defenseclaw/_data/policies/guardrail-use-cases
	@rm -rf cli/defenseclaw/_data/policies/yara
	@mkdir -p cli/defenseclaw/_data/policies/yara
	@rm -rf cli/defenseclaw/_data/splunk_o11y_dashboards
	cp policies/rego/*.rego cli/defenseclaw/_data/policies/rego/
	rm -f cli/defenseclaw/_data/policies/rego/*_test.rego
	cp policies/*.yaml cli/defenseclaw/_data/policies/
	cp -r policies/guardrail/default cli/defenseclaw/_data/policies/guardrail/
	cp -r policies/guardrail/strict cli/defenseclaw/_data/policies/guardrail/
	cp -r policies/guardrail/permissive cli/defenseclaw/_data/policies/guardrail/
	cp policies/guardrail/tool-chains.json cli/defenseclaw/_data/policies/guardrail/
	cp policies/guardrail/self-protection-rules.json cli/defenseclaw/_data/policies/guardrail/
	cp -r policies/guardrail-use-cases cli/defenseclaw/_data/policies/
	cp -r policies/yara/mcp-tools cli/defenseclaw/_data/policies/yara/
	@# Use the canonical generator without repairing tracked docs before CI checks.
	$(PYTHON) scripts/gen_envvars_docs.py --bundle-only
	cp -r skills/codeguard cli/defenseclaw/_data/skills/
	@# Curated LLM model catalog consumed by `defenseclaw setup llm` and the
	@# Textual TUI model picker via importlib.resources. Tracked source lives
	@# at bundles/llm/; _data/llm/ is the gitignored build-staging copy.
	cp bundles/llm/model_catalog.json cli/defenseclaw/_data/llm/
	@# Reviewed default price table; only the CLI writers read it (init, setup tokenomics, upgrade).
	cp bundles/pricing/default-pricing.json cli/defenseclaw/_data/pricing/
	@# v8 config contracts are canonical under schemas/. The wheel receives
	@# exact build-staging copies so importlib.resources works after install.
	cp schemas/config/v8/defenseclaw-config.schema.json cli/defenseclaw/_data/config/v8/
	cp schemas/config/v8/reference/observability.yaml cli/defenseclaw/_data/config/v8/
	cp schemas/config/v8/reference/observability.md cli/defenseclaw/_data/config/v8/
	@# Git stores the reproducible telemetry runtime artifacts as deterministic
	@# gzip members. Wheels keep the stable public contract: exact raw JSON under
	@# the same six resource names used by installed CLI code.
	"$(BOOTSTRAP_PYTHON)" scripts/telemetry_runtime_assets.py \
		--root . --stage cli/defenseclaw/_data/telemetry/v8
	@# splunk_local_bridge and local_observability_stack are bind-mounted by Docker
	@# (Grafana, Loki, Splunk, etc.) when `defenseclaw obs up` is running. Prefer
	@# rsync-with-delete over `rm -rf && cp -r` because Docker Desktop on macOS
	@# captures the directory inode at container start time; replacing the inode
	@# silently empties the in-container view of the bind-mounted volume until the
	@# container is recreated. rsync --inplace --delete keeps the inode stable,
	@# mutates files in place, and prunes anything no longer in bundles/ so
	@# dashboard / dashcfg edits propagate without restarting the obs stack.
	@#
	@# Hosted Windows runners ship no rsync (`make install` for the connector
	@# contract matrix died here with CreateProcess failed). Fall back to a plain
	@# mirror there. That fallback loses inode stability during package staging;
	@# the runtime controller refreshes the user's seeded stack with atomic file
	@# replacement on every supported OS. Mirrors the rsync-or-cp guard in
	@# sync-openclaw-extension above.
	@for d in splunk_local_bridge local_observability_stack; do \
	  if command -v rsync >/dev/null 2>&1; then \
	    if [ "$$d" = "local_observability_stack" ]; then \
	      rsync -a --delete --delete-excluded --inplace \
	        --exclude='/.grafana-admin-password' \
	        --exclude='/..grafana-admin-password.*.tmp' \
	        --exclude='/.grafana-access-mode' \
	        --exclude='/..grafana-access-mode.*.tmp' \
	        "bundles/$$d/" "cli/defenseclaw/_data/$$d/"; \
	    else \
	      rsync -a --delete --inplace "bundles/$$d/" "cli/defenseclaw/_data/$$d/"; \
	    fi; \
	  else \
	    rm -rf "cli/defenseclaw/_data/$$d"; \
	    mkdir -p "cli/defenseclaw/_data/$$d"; \
	    cp -R "bundles/$$d/." "cli/defenseclaw/_data/$$d/"; \
	  fi; \
	  if [ "$$d" = "local_observability_stack" ]; then \
	    rm -rf "cli/defenseclaw/_data/$$d/.grafana-admin-password" \
	      "cli/defenseclaw/_data/$$d"/..grafana-admin-password.*.tmp \
	      "cli/defenseclaw/_data/$$d/.grafana-access-mode" \
	      "cli/defenseclaw/_data/$$d"/..grafana-access-mode.*.tmp \
	      "cli/defenseclaw/_data/$$d/docker-compose.fleet.yml" \
	      "cli/defenseclaw/_data/$$d/prometheus/examples/fleet.yml" \
	      "cli/defenseclaw/_data/$$d/grafana/dashboards/defenseclaw-fleet.json"; \
	  fi; \
	done
	cp -r bundles/splunk_o11y_dashboards cli/defenseclaw/_data/
	@# The legacy openshell-sandbox assets were removed; drop copies an older
	@# build left in this ignored staging tree so wheels cannot ship them.
	@rm -rf cli/defenseclaw/_data/policies/openshell cli/defenseclaw/_data/scripts

# Gateway archives with the published names. The Release workflow builds the
# same names with goreleaser; this target is for local and CI install tests.
DIST_TARGETS ?= linux/amd64 linux/arm64 darwin/arm64 windows/amd64

dist-gateway: _checkout-write-preflight sync-openclaw-extension
	@mkdir -p $(DIST_DIR)
	@set -e; out="$$(cd $(DIST_DIR) && pwd)"; for pair in $(DIST_TARGETS); do \
		goos=$${pair%%/*}; goarch=$${pair##*/}; exe=""; [ "$$goos" = windows ] && exe=.exe; \
		stage="$$(mktemp -d)"; \
		echo "Building gateway $${goos}/$${goarch}..."; \
		CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION) $(BUILD_INFO_LDFLAGS)" \
			-o "$$stage/defenseclaw-gateway$$exe" ./cmd/defenseclaw; \
		CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION) $(BUILD_INFO_LDFLAGS)" \
			-o "$$stage/defenseclaw-acp$$exe" ./cmd/defenseclaw-acp; \
		if [ "$$goos" != windows ]; then \
			CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION) $(BUILD_INFO_LDFLAGS)" \
				-o "$$stage/defenseclaw-hook-user" ./cmd/defenseclaw-hook-user; \
			CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" \
				-o "$$stage/defenseclaw-hook-post" ./cmd/defenseclaw-hook-post; \
		fi; \
		if [ "$$goos" = windows ]; then \
			CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch go build -trimpath -ldflags "-s -w -H=windowsgui -X main.version=$(VERSION) $(BUILD_INFO_LDFLAGS)" \
				-o "$$stage/defenseclaw-hook.exe" ./cmd/defenseclaw-hook; \
			CGO_ENABLED=0 GOOS=$$goos GOARCH=$$goarch go build -trimpath -ldflags "-s -w -H=windowsgui -X main.version=$(VERSION) $(BUILD_INFO_LDFLAGS)" \
				-o "$$stage/defenseclaw-hook-guard.exe" ./cmd/defenseclaw-hook-guard; \
			rm -f "$$out/defenseclaw-$(VERSION)-$$goos-$$goarch.zip"; \
			(cd "$$stage" && zip -q "$$out/defenseclaw-$(VERSION)-$$goos-$$goarch.zip" ./*); \
		else \
			COPYFILE_DISABLE=1 tar -czf "$$out/defenseclaw-$(VERSION)-$$goos-$$goarch.tar.gz" -C "$$stage" .; \
		fi; \
		rm -rf "$$stage"; \
	done

# Claude Cowork VM sensor packages (packaging/cowork-vm): the linux gateway
# and sensor helper, then defenseclaw-cowork-<arch>.tar.gz per VM architecture
# in COWORK_VM_OUT. Signing is a separate step (packaging/cowork-vm/sign.sh;
# the release workflow's cowork-vm job). The rule packs ship until the gateway
# starts without them with guardrails off (R108-COWORK-4): set
# COWORK_VM_POLICIES= to leave them out. COWORK_VM_CA adds a collector CA.
COWORK_VM_OUT ?= dist/cowork-vm
COWORK_VM_POLICIES ?= policies
COWORK_VM_CA ?=
cowork-vm-packages: _checkout-write-preflight sync-openclaw-extension
	@set -e; for arch in amd64 arm64; do \
		bin="$(COWORK_VM_OUT)/bin/$$arch"; mkdir -p "$$bin"; \
		echo "Building the Cowork VM sensor for linux/$$arch..."; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -buildvcs=false \
			-ldflags "-s -w -X main.version=$(VERSION) $(BUILD_INFO_LDFLAGS)" -o "$$bin/defenseclaw-gateway" ./cmd/defenseclaw; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -buildvcs=false \
			-ldflags "-s -w -X main.version=$(VERSION) -X main.commit=$(GIT_COMMIT)" -o "$$bin/defenseclaw-sensor-helper" ./cmd/defenseclaw-sensor-helper; \
		packaging/cowork-vm/build.sh --arch $$arch --version $(VERSION) --gateway "$$bin/defenseclaw-gateway" \
			--helper "$$bin/defenseclaw-sensor-helper" --out-dir $(COWORK_VM_OUT) \
			$(if $(COWORK_VM_POLICIES),--policies $(COWORK_VM_POLICIES)) $(if $(COWORK_VM_CA),--collector-ca $(COWORK_VM_CA)); \
	done

# The package, signature and install.sh refusal contract (no Go build).
cowork-vm-test:
	packaging/cowork-vm/test-package.sh

# The installers and the 0.8.x handoff, stamped with this version.
dist-installers:
	@mkdir -p $(DIST_DIR)
	@for script in install.sh install.ps1 defenseclaw-upgrade.sh; do \
		sed 's/__DEFENSECLAW_VERSION__/$(VERSION)/g' scripts/$$script > $(DIST_DIR)/$$script; \
	done
	@chmod 755 $(DIST_DIR)/install.sh $(DIST_DIR)/defenseclaw-upgrade.sh

# Hash-pinned dependencies for the wheel, so installs never resolve live.
dist-requirements:
	@mkdir -p $(DIST_DIR)
	uv export --frozen --no-dev --no-emit-project --no-header --format requirements-txt \
		-o $(DIST_DIR)/defenseclaw-$(VERSION)-requirements.txt

dist-test: _checkout-write-preflight
	@mkdir -p $(DIST_DIR)/test
	cp scripts/test-e2e-tool-block.sh $(DIST_DIR)/test/
	cp scripts/test-e2e-cli.py $(DIST_DIR)/test/ 2>/dev/null || true
	cp scripts/test-e2e-spark.sh $(DIST_DIR)/test/ 2>/dev/null || true
	cp scripts/test-e2e-mac.sh $(DIST_DIR)/test/ 2>/dev/null || true
	chmod +x $(DIST_DIR)/test/*.sh 2>/dev/null || true
	@echo "Test scripts copied to $(DIST_DIR)/test/"

dist-checksums: _checkout-write-preflight
	@test -d $(DIST_DIR) || { echo "Run 'make dist' first"; exit 1; }
	cd $(DIST_DIR) && find . -maxdepth 1 -type f ! -name '.*' ! -name 'checksums.txt*' | sed 's#^\./##' | sort | xargs shasum -a 256 > checksums.txt
	@echo "Checksums written to $(DIST_DIR)/checksums.txt"

dist-clean: _checkout-write-preflight
	rm -rf $(DIST_DIR)
	rm -rf cli/defenseclaw/_data

clean:
	rm -f $(GATEWAY) $(GATEWAY)$(EXE) $(ACP_GUARD) $(ACP_GUARD)$(EXE) defenseclaw-hook-post $(HOOK_LAUNCHER).exe $(BINARY)-linux-* $(BINARY)-darwin-* $(ACP_GUARD)-linux-* $(ACP_GUARD)-darwin-* $(ACP_GUARD)-windows-*.exe $(HOOK_LAUNCHER)-windows-*.exe
	rm -rf $(VENV) cli/*.egg-info
	rm -rf $(PLUGIN_DIR)/dist $(PLUGIN_DIR)/node_modules
	rm -f coverage.out coverage-py.xml
	rm -rf cli/defenseclaw/_data
	rm -rf build/macos-app
	find cli/ -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
