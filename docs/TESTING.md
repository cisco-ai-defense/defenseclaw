# Testing

DefenseClaw has Python, Go, TypeScript, Rego, docs, and end-to-end test surfaces. Use the smallest focused target while developing, then run the broader gates before opening a PR.

## Common Targets

| Command | Scope |
|---------|-------|
| `make test` | Python CLI unit tests plus focused Go gateway/test packages |
| `make cli-test` | Python `pytest` suite under `cli/tests/` |
| `make cli-test-cov` | Python pytest coverage report |
| `make tui-test` | Textual TUI suite under `cli/tests/tui/` |
| `make gateway-test` | Race-enabled Go tests for gateway (as `GO_TEST_SHARDS` parallel shards, default 8) and `test/` |
| `make security-suite-test` | Deterministic security + PII coverage suite (regex + stubbed judge); see [SECURITY-TEST-SUITE.md](SECURITY-TEST-SUITE.md) |
| `make security-suite-eval` | Live LLM-judge scoring of the security + PII corpus (needs `DEFENSECLAW_LLM_KEY`) |
| `make go-test-cov` | Race-enabled Go coverage across all packages (gateway and audit as parallel shards) |
| `make ts-test` | OpenClaw plugin Vitest suite |
| `make rego-test` | OPA tests for `policies/rego/` |
| `make check` | v7 parity, observability-v8, dashboard, provider, model-catalog, and guardrail-catalog gates |
| `make lint` | Ruff, Go formatting/linting, the go.mod no-toolchain check, the repro-flags and assemble parity checks, and a Python compile check |

## Focused Tests

```bash
# One Python test module
make test-file FILE=test_cmd_plugin

# One Go package or test
go test ./internal/gateway -run TestProviderCoverageCorpus -count=1

# The whole gateway package runs past go test's default 10m deadline
go test ./internal/gateway -count=1 -timeout 30m

# One TypeScript plugin test
cd extensions/defenseclaw
npx --prefer-offline --no-install vitest run src/__tests__/provider-coverage.test.ts

# Rego policy tests
opa test policies/rego/ -v
```

## Tests That Run a Decision Without a File System

Some decisions judge a call by its words alone, with no file system behind
it: a sandbox copy-mode call that may name the SSH folder names files of the
sandbox, which the host does not have. `internal/fixturefs` provides `Unread`
for this. While a decision runs inside `Unread`, reads on that goroutine see no
files, and other goroutines are not affected. The shipped gateway uses it too,
so tests of these decisions run the same code as the gateway.

To tell which goroutine is inside `Unread`, `fixturefs` keys each check by
goroutine, and the cost of the key depends on the platform:

| Platform | Key | Cost of each check while a decision runs |
|---|---|---|
| Linux and Windows | The id of the operating system thread, which `Unread` holds its goroutine on | One thread-id call |
| macOS | The goroutine number, read from a stack capture | One stack capture |

A check is made by every `fixturefs.Map` call, by the direct `Unreadable` checks
in `internal/hookpaths` and by `fixturefs.Go`. On macOS these decisions, and
other hooks running at the same time, therefore take longer; the verdicts are
the same. macOS keeps the stack capture because a thread-id key is not yet
proven correct there, and a wrong key could make other goroutines read as
inside `Unread`, which would weaken verdicts. Do not change the macOS key
without running these tests on a Mac. `TestUnreadKeyStrategyPerPlatform` in
`internal/fixturefs` fails if macOS stops using the stack capture or if Linux
or Windows go back to it.

## TUI Tests

The Textual TUI (`cli/defenseclaw/tui/`) is tested mostly without a running
app. Write tests in this order:

1. **Unit tests first.** Test the pure panel models (`panels/*.py`),
   services (`services/*_state.py`) and helpers directly. This is where
   behaviour, key handling and command intents are covered.
2. **At most two Pilot tests per new screen**, at `size=(80, 24)`, built on
   `fixtures.snapshot_app(tmp_path)` (a fake-data app that never reads the
   real home, gateway or SQLite). Prove the screen opens, its primary
   content is on screen, and it closes.
3. **Journeys only for mutating flows**: one happy path from the key press to
   the argv captured by a fake `app.executor.run`, plus one real regression.

`cli/tests/tui/test_smoke.py` covers every panel in `PANELS`, the cheap
modals and global key routing at 80x24, so a new panel is smoke-tested
automatically. Tests that call `app.run_test(` are marked `tui_pilot`
automatically; `-m "not tui_pilot"` runs only the unit tests. The TUI
`conftest.py` stubs agent discovery for every test and the CLI's quiet
`--json` loads for Pilot tests.

Don't:

- assert UI copy, except security or contract strings
- use sleeps to wait for the app (await `pilot.pause()` or the worker)
- assert private attributes where a model API exists
- touch real host discovery, the network or a gateway
- compare golden SVG snapshots

Run the suite with `make tui-test`, or in parallel with
`.venv/bin/python -m pytest cli/tests/tui -q -n 4`. To see what a screen
looks like without a terminal, print it as text:

```bash
.venv/bin/python .claude/skills/defenseclaw-tui/scripts/render.py --panel setup --size 80x24
.venv/bin/python .claude/skills/defenseclaw-tui/scripts/render.py --keys : "text:policy list" enter
```

## End-to-End Tests

E2E orchestration lives in `.github/workflows/e2e.yml`,
`scripts/test-e2e-full-stack.sh`, and `test/e2e/`. Its runner and profile
contract is documented in [E2E.md](E2E.md).

Run E2E tests only when the required local services, credentials, and platform assumptions are available.

The OpenCode bridge also has an opt-in test against an already downloaded
vendor CLI. It uses a temporary home, a local fake model and a local fake
gateway to verify allow and block for native `shell`, `read`, `write`, `edit`
and `patch` calls, including their exact arguments and correlated results,
through both automatic discovery and a configured directory entrypoint.
The patch fixture uses a GPT-family model ID because V2 selects that tool by
model family; all model responses still come from the local fake API.
The fake HTTP transport substitutes for native connected-peer verification;
the connector transport suites test that boundary separately.
It installs nothing and needs no
model credentials. On a POSIX host, run it with an OpenCode V2 binary:

```bash
python3 scripts/test_opencode_plugin_live.py --binary /path/to/opencode-v2 --major 2
```

Use `--tool shell|read|write|edit|patch` to run one tool, or
`--registration auto|configured` to select one registration path. The default
runs all 20 combinations (five tools, two registration paths, allow and block).

## Install and Upgrade Tests

`scripts/test-install-lifecycle.sh` (macOS and Linux) and
`scripts/test-install-lifecycle.ps1` (Windows) run the real installers against
a release-shaped asset directory. Every lane uses its own throwaway `HOME` and
a free gateway port, so the machine's own install is never touched. (The
Windows `upgrade-0.X.Y` lanes are the exception noted below.)

```bash
# Assets for the host platform, built from the working tree.
scripts/build-release-assets.sh 1.0.1 /tmp/dc-1.0.1
scripts/build-release-assets.sh 1.0.0 /tmp/dc-1.0.0

scripts/test-install-lifecycle.sh --assets /tmp/dc-1.0.1 --previous-assets /tmp/dc-1.0.0 \
  --lanes "fresh upgrade-previous upgrade-0.8.10 handoff drills"
```

| Lane | What it proves |
| --- | --- |
| `fresh` | A piped install (as the one-liner runs it), then a same-version repair that changes nothing |
| `upgrade-previous` | Upgrade from `--previous-assets`, `defenseclaw rollback`, roll forward, and keeping rolled-back data |
| `upgrade-0.X.Y` | Upgrade from a published 0.x release, then rollback and roll forward. `upgrade-0.8.4` imports a pre-v8 configuration and needs `cosign` on `PATH` |
| `handoff` | 0.8.8-0.8.10 `defenseclaw upgrade` running `defenseclaw-upgrade.sh` with the frozen arguments |
| `drills` | A gateway that never becomes healthy, a migration that fails halfway, a configuration from a newer release, a CLI broken at import, an install killed mid-swap, and a stale `gateway.pid` |
| `macos-app` | The app bundle is swapped with the runtime and restored by rollback (macOS only) |

On macOS and Linux, `upgrade-0.X.Y` retries the legacy installer at most twice
when its release download reports HTTP 5xx. Checksum failures and other
installer errors fail the lane immediately. The Unix Standalone Lifecycle CI
job logs each enterprise Unix test name and runs that suite separately from
the other lifecycle packages so a stalled test can be identified.

When `cosign` is installed and the assets carry `checksums.txt.bundle`, the
`fresh` lane also checks that the installer verified the release signature.
The PowerShell script takes `-Assets`, `-PreviousAssets` and `-Lanes`. Its
lanes are `fresh`, `setup-import` (replacing a synthetic 0.8.x Setup install),
`files-in-use` (a running hook blocks a swap until it exits), `files-in-use-venv`
(a program running from the venv stops an install; an install waits for one that
exits), `failure-drill` and `failure-drill-exit3` (an upgrade whose
gateway refuses to start, or exits 3 without running, is undone), `policy` (the `DisableSelfUpdate` refusal;
needs an elevated shell), and `upgrade-previous` and `shim`, which need
`-PreviousAssets`. `upgrade-0.X.Y` (0.8.0-0.8.3) needs `-CodexExe`, a Codex CLI
`codex.exe`: 0.x sets up the codex connector, and DefenseClaw on Windows runs
Codex only from where its installer puts it. Unless Codex is already
installed there, the lane copies it into the real profile's
`%LOCALAPPDATA%\Programs\OpenAI\Codex\bin` and removes it afterwards.

## Enterprise Install Lanes

The standalone managed-enterprise packages have their own install lanes.
They install and remove system services, so run them only on a disposable
host (a CI runner, a container or a throwaway VM), as root or from an
elevated shell.

CI runs these lanes on each pull request that changes managed code: the
`.deb` on Ubuntu 24.04, the
`.rpm` in RHEL 9 and RHEL 8 containers that boot systemd, the macOS `.pkg` on
a macOS runner, and the unsigned Windows Setup on a Windows runner. Each lane
runs install, a second `ensure` that must change nothing, `verify`, `status`,
the detection script and uninstall, and checks every lifecycle result.

| Script | What it does |
| --- | --- |
| `scripts/test-enterprise-unix-install.sh` | Installs a `.deb`, `.rpm` or macOS `.pkg`, applies Claude Code and Codex machine policy, checks no-op `ensure`, `verify`, `status`, MDM detection and uninstall. Fresh installs and upgrades on every OS leave host kernel settings as found. Linux results report current namespace and ptrace facts; the lane checks those warnings against `security_complete` |
| `scripts/test-enterprise-linux-container.sh` | Runs the Linux lane in a container that boots systemd (`--image`), for a distribution other than the host's |
| `scripts/test-enterprise-windows-install.ps1` | Runs the hash-pinned unsigned `DefenseClawSetup-Enterprise-Standalone-x64.exe` through `/ensure`, a no-op `/ensure`, `verify`, `status`, `detect.ps1`, the installed CLI's own `ensure` and `/uninstall`. Checks the four services, the HKLM marker, the Add/Remove Programs entry, and that the Codex requirements and the Claude Code managed-settings fragment name the DefenseClaw hook after `/ensure` and are gone after `/uninstall`. `-Groups` runs part of the lane after its install (CI runs each Windows lane as two jobs that together run every step once) |
| `scripts/check_enterprise_lifecycle_result.py` | Checks one saved lifecycle result against the step contract. Every lane uses it. Any unexpected error or warning fails; `--policy-view-status` matches Linux kernel fact warnings to incomplete security, and `--complete` requires full coverage and security |

Build the packages the lanes install:

- **Linux deb, rpm and payload tarball:** `make packaging-linux-enterprise`
  runs a GoReleaser snapshot of the release config into `dist/`. It needs
  GoReleaser v2; `ci.yml` and `release.yaml` pin v2.15.4, so install the
  same version (`go install github.com/goreleaser/goreleaser/v2@v2.15.4`).
  `GORELEASER_CURRENT_TAG` sets the version: `v9.9.9` builds
  `9.9.9-SNAPSHOT-<commit>`. To test an upgrade, build the second package
  with a higher tag.
- **macOS pkg:** `make packaging-macos-enterprise VERSION=<version>` runs
  `scripts/build-macos-enterprise-pkg.sh` on a Mac with Go and the Xcode
  command line tools, and writes
  `dist/defenseclaw-enterprise-<version>-darwin-arm64.pkg`. The Makefile's
  default `VERSION` is an old release number, so always pass `VERSION`:
  the package refuses to install over a newer deployment, so a build for an
  upgrade test needs a version above the installed one. See
  [packaging/macos/PACKAGING.md](../packaging/macos/PACKAGING.md).

```bash
# Unsigned deb and rpm from the release config, then the rpm lane on RHEL 9.
GORELEASER_CURRENT_TAG=v9.9.9 make packaging-linux-enterprise
v=$(python3 -c 'import json; print(json.load(open("dist/metadata.json"))["version"])')
scripts/test-enterprise-linux-container.sh \
  --image registry.access.redhat.com/ubi9/ubi-init \
  --package "dist/defenseclaw-enterprise-$v-linux-amd64.rpm" --version "$v"

# Unsigned macOS pkg (on a Mac), then the pkg lane on a disposable Mac.
make packaging-macos-enterprise VERSION=9.9.9
sudo bash scripts/test-enterprise-unix-install.sh \
  --package dist/defenseclaw-enterprise-9.9.9-darwin-arm64.pkg --version 9.9.9
```

On every pull request, `ci.yml` runs the deb lane on the Ubuntu 24.04
runner, the rpm lane in RHEL 9 and RHEL 8 UBI containers, the pkg lane on
`macos-latest` and the Windows lane on `windows-latest`. Each lane uploads
its lifecycle results as an artifact.

Standalone Windows enrolls a user for a connector only when it finds the
connector's CLI in that user's profile, and the Windows runner has neither
Claude Code nor Codex. The Windows lane therefore writes the npm package
manifests listed in `testdata/enterprise_install_lane/windows-agents.json`
into the runner account's profile, removes them at the end, and refuses a host
where they already exist. Windows reports `security_complete` false until an
administrator records the live Claude Code policy proof
(`Repair -AttestClaudeEffectivePolicy`, see
[WINDOWS-ENTERPRISE-CERTIFICATION.md](WINDOWS-ENTERPRISE-CERTIFICATION.md)),
so the Windows lane requires `coverage_complete` and requires
`security_complete` to stay false.

### Which pull requests run the managed lanes

`.github/managed-paths.txt` lists the managed code: whole managed packages and
directories in `[managed]`, and shared files with managed branches in
`[managed_impacting]`. A pull request that changes a listed path runs
`Enterprise Required` in `ci.yml` (the install, upgrade, Setup-contract and
lifecycle lanes) and the Windows Go, Windows Python and PowerShell suites in
`windows-native.yml`. Those are where the PowerShell enterprise smokes run.
Any Go change also runs the enterprise lanes. `make check-managed-paths`
fails when a tracked file whose path looks managed is in no section. When
you add a managed file, or add a managed branch to a shared file, add it to
the manifest.

Run `packaging/windows/tests/enterprise-bootstrap-smoke.ps1` by hand as a
standard user, or from an elevated PowerShell 5.1 or 7 session (elevated SSH
works). The elevated run needs a medium-integrity non-admin worker. It uses the
UAC-linked limited token when it can. Otherwise it creates a throwaway local
standard user and a one-shot scheduled task and removes both afterwards, so that
session must be allowed to create local users and scheduled tasks. If Windows
still holds that user's profile, the next run removes it.

## CI Workflows

Ordinary PRs stay fast, while the release dispatch tests the final signed
assets on every platform before publishing them. See the
[Release Runbook](RELEASE_RUNBOOK.md) for how to cut a release.

| Workflow | Purpose |
|----------|---------|
| `.github/workflows/ci.yml` | Language, parity and lint checks on every PR, plus `install-smoke`: the install lifecycle lanes on Linux and Windows against assets built from the PR, and the enterprise install lanes (deb, rpm, macOS pkg and Windows services). Each push to a pull request cancels its running CI, so on a busy branch run `gh workflow run ci.yml --ref <branch>` (and `windows-native.yml`): a dispatch tests that commit to the end and later pushes do not cancel it |
| `.github/workflows/windows-native.yml` | Native Windows Go, Python and PowerShell suites, aggregated by `Windows Native Required`; the Windows Python shards run the `packaging/windows/tests` enterprise smokes |
| `.github/workflows/windows-deterministic-build.yml` | The AVC reproducibility gate: byte-identical repro JSON and `assemble.sh` output on Linux and macOS. It runs when a pull request changes the build kit, its fixture or `go.mod` (`REPRO_PATHS` in `scripts/ci_changes.py`), and `Windows Deterministic Build Required` always reports |
| `.github/workflows/telemetry-registry.yml` | Exhaustive telemetry-registry mutation, provenance, and failure-atomicity suites for telemetry-sensitive PRs, nightly, and manual dispatch |
| `.github/workflows/e2e.yml` | Self-hosted end-to-end suites and scheduled validation |
| `.github/workflows/release.yaml` | One manual build, sign, install-gate, `enterprise-upgrade-gate` and publish pipeline for a reviewed `main` commit. The `enterprise-upgrade-gate` job upgrades the previous 1.x enterprise package on a deb, rpm, pkg and Windows host and checks that the administrator config kept its intent; see [The enterprise upgrade gate](RELEASE_RUNBOOK.md#the-enterprise-upgrade-gate) |

Ordinary PR and main CI always run `make telemetry-check`, which compiles the
real registry and rejects stale generated runtime or Go outputs. The two
exhaustive telemetry mutation suites are excluded from the regular Python
shards and run only when their registry, compiler, renderer, schema, generated
output, test, or dependency inputs change. They also run nightly and through
manual dispatch. This keeps the common CI path fast without weakening the
exhaustive gate for changes that can affect telemetry generation.

## Before a PR

```bash
make lint
make test
make ts-test
make rego-test
make check
```

For a change to the installers, migrations or gateway startup, also run the
install lifecycle lanes above.
