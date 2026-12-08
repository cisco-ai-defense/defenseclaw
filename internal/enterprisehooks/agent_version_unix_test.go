// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package enterprisehooks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hermes prints its version on stderr when stdout is not a terminal; the
// enumerator reported "no hermes installation found" for an installed agent.
func TestExecUnixAgentVersionFallsBackToStderr(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "hermes")
	body := "#!/bin/sh\necho \"Hermes Agent v0.21.5+2581.g74dc4ac (2026.9.24)\" >&2\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := execUnixAgentVersion(context.Background(), script, dir, ""); got != "0.21.5+2581.g74dc4ac" {
		t.Fatalf("version = %q", got)
	}
	stdout := filepath.Join(dir, "codex")
	if err := os.WriteFile(stdout, []byte("#!/bin/sh\necho codex-cli 0.157.1\necho noise 9.9.9 >&2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := execUnixAgentVersion(context.Background(), stdout, dir, ""); got != "0.157.1" {
		t.Fatalf("stdout version must win: %q", got)
	}
}

// Hermes needs a writable state directory even for --version, and the
// enumerator sees homes read-only; the probe relocates its state into a
// private scratch directory that is removed afterwards.
func TestExecUnixAgentVersionGivesStatefulAgentsAScratchDir(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "scratch-path")
	script := filepath.Join(dir, "hermes")
	body := "#!/bin/sh\n[ -n \"$HERMES_HOME\" ] && touch \"$HERMES_HOME/lock\" || exit 1\necho \"$HERMES_HOME\" > " + marker + "\necho \"Hermes Agent v0.21.5\"\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := execUnixAgentVersion(context.Background(), script, dir, "HERMES_HOME"); got != "0.21.5" {
		t.Fatalf("version = %q", got)
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	scratch := strings.TrimSpace(string(data))
	if scratch == "" || strings.HasPrefix(scratch, dir) {
		t.Fatalf("scratch dir = %q", scratch)
	}
	if _, err := os.Stat(scratch); !os.IsNotExist(err) {
		t.Fatalf("scratch dir %s was not removed", scratch)
	}
}

// A current Hermes refuses --version outside a committed dependency
// environment, which left the managed enumerator without a Hermes version
// and no hook written; the install stamp names the release without running
// anything (GAP-0193).
func TestDiscoverUnixAgentVersionReadsHermesInstallStamp(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".hermes", "hermes-agent")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stamp := filepath.Join(dir, "install-stamp.json")
	if err := os.WriteFile(stamp, []byte(`{"baseVersion":"0.21.5","displayVersion":"0.21.5+8332.g3d304a1"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, reason := DiscoverUnixAgentVersion(context.Background(), home, "hermes", false); got != "0.21.5+8332.g3d304a1" {
		t.Fatalf("version = %q (%s)", got, reason)
	}
	if err := os.WriteFile(stamp, []byte(`{"baseVersion":"0.21.5","displayVersion":"unknown"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, reason := DiscoverUnixAgentVersion(context.Background(), home, "hermes", false); got != "0.21.5" {
		t.Fatalf("base version = %q (%s)", got, reason)
	}
}

// A prerelease that ends in "v" must survive extraction; the root parent
// compared the extracted token with the worker's answer and dropped
// "1.2.0-dev" as "1.2.0-de".
func TestExtractUnixAgentVersionKeepsTrailingV(t *testing.T) {
	for line, want := range map[string]string{
		"opencode 1.2.0-dev":                     "1.2.0-dev",
		"1.2.0-dev":                              "1.2.0-dev",
		"v1.4.2":                                 "1.4.2",
		"amp (v0.9.1-rev)":                       "0.9.1-rev",
		"codex-cli 0.142.0":                      "0.142.0",
		"2.1.187 (Claude Code)":                  "2.1.187",
		"Hermes Agent v0.21.5+2581.g74dc4ac (x)": "0.21.5+2581.g74dc4ac",
		"no version here":                        "",
	} {
		if got := ExtractUnixAgentVersion(line); got != want {
			t.Errorf("ExtractUnixAgentVersion(%q) = %q, want %q", line, got, want)
		}
	}
	if !ValidUnixAgentVersion("1.2.0-dev") || ValidUnixAgentVersion("$(id)") || ValidUnixAgentVersion("v1.2.0") {
		t.Fatal("ValidUnixAgentVersion must accept exactly the metadata version form")
	}
}

func writeTestPackage(t *testing.T, dir, name, version string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"name":"` + name + `","version":"` + version + `"}`
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Agents installed with a Node version manager, a custom npm prefix, pnpm
// or Volta were never found, so no row was written and the per-user
// connector ran with no DefenseClaw hook.
func TestDiscoverUnixAgentVersionFindsVersionManagerInstalls(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("extended discovery runs only in the per-user worker, never as root")
	}
	origPrefixes := machinePrefixes
	machinePrefixes = func() []string { return nil }
	SetStandaloneUnix(true)
	t.Cleanup(func() { machinePrefixes = origPrefixes; SetStandaloneUnix(false) })
	home := t.TempDir()
	// nvm: the newest Node that has the package wins.
	writeTestPackage(t, filepath.Join(home, ".nvm", "versions", "node", "v20.1.0", "lib", "node_modules", "@opencode", "cli"), "@opencode/cli", "0.9.0")
	writeTestPackage(t, filepath.Join(home, ".nvm", "versions", "node", "v22.11.0", "lib", "node_modules", "@opencode", "cli"), "@opencode/cli", "1.2.0-dev")
	// fnm, asdf and mise Node installs.
	writeTestPackage(t, filepath.Join(home, ".local", "share", "fnm", "node-versions", "v22.0.0", "installation", "lib", "node_modules", "@github", "copilot"), "@github/copilot", "1.0.3")
	writeTestPackage(t, filepath.Join(home, ".asdf", "installs", "nodejs", "22.3.0", "lib", "node_modules", "@ampcode", "cli"), "@ampcode/cli", "0.0.170")
	writeTestPackage(t, filepath.Join(home, ".local", "share", "mise", "installs", "node", "22.4.0", "lib", "node_modules", "@openai", "codex"), "@openai/codex", "0.160.0")
	for connector, want := range map[string]string{"opencode": "1.2.0-dev", "copilot": "1.0.3", "amp": "0.0.170", "codex": "0.160.0"} {
		if got, reason := DiscoverUnixAgentVersion(context.Background(), home, connector, false); got != want {
			t.Errorf("%s version = %q (%s), want %q", connector, got, reason, want)
		}
	}

	// A custom npm prefix from ~/.npmrc, pnpm's global store and Volta's
	// per-package image.
	for name, layout := range map[string]func(home string) string{
		"npmrc": func(home string) string {
			if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte("fund=false\nprefix=${HOME}/tools/npm\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(home, "tools", "npm", "lib", "node_modules", "@github", "copilot")
		},
		"pnpm": func(home string) string {
			return filepath.Join(home, ".local", "share", "pnpm", "global", "5", "node_modules", "@github", "copilot")
		},
		"volta": func(home string) string {
			return filepath.Join(home, ".volta", "tools", "image", "packages", "@github", "copilot", "lib", "node_modules", "@github", "copilot")
		},
	} {
		other := t.TempDir()
		writeTestPackage(t, layout(other), "@github/copilot", "1.0.4")
		if got, reason := DiscoverUnixAgentVersion(context.Background(), other, "copilot", false); got != "1.0.4" {
			t.Errorf("%s layout: copilot version = %q (%s)", name, got, reason)
		}
	}

	// The --version fallback and the worker PATH see the nvm bin dir.
	bin := filepath.Join(home, ".nvm", "versions", "node", "v22.11.0", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "devin"), []byte("#!/bin/sh\necho 'devin 2026.1.2'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, reason := DiscoverUnixAgentVersion(context.Background(), home, "devin", true); got != "2026.1.2" {
		t.Fatalf("devin under nvm: %q (%s)", got, reason)
	}
	found := false
	for _, dir := range unixAgentDiscoveryDirs(home) {
		found = found || dir == bin
	}
	if !found {
		t.Fatalf("the nvm bin directory must be searched: %v", unixAgentDiscoveryDirs(home))
	}

	// Outside the standalone worker (the Secure Client guardian runs the
	// installer as root) the search stays the original fixed list and
	// never reads the home.
	SetStandaloneUnix(false)
	want := []string{
		filepath.Join(home, ".local", "bin"), filepath.Join(home, ".npm-global", "bin"), filepath.Join(home, ".bun", "bin"),
		filepath.Join(home, ".opencode", "bin"), filepath.Join(home, "bin"),
	}
	if got := unixAgentDiscoveryDirs(home); strings.Join(got, ":") != strings.Join(want, ":") {
		t.Fatalf("non-standalone search dirs changed: %v", got)
	}
	if got, _ := DiscoverUnixAgentVersion(context.Background(), home, "opencode", false); got != "" {
		t.Fatalf("non-standalone discovery must not search version managers: %q", got)
	}
}

// GAP-0637: the per-user worker may find a CLI through a searched bin link
// while its package lives under a custom npm prefix. The package still
// identifies the installed version when the bounded live probe cannot read
// one. A readable live version takes precedence over older metadata.
func TestDiscoverUnixAgentVersionReadsLinkedPackageMetadata(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the per-user worker runs with the account's credentials")
	}
	oldPrefixes := machinePrefixes
	machinePrefixes = func() []string { return nil }
	SetStandaloneUnix(true)
	t.Cleanup(func() { machinePrefixes = oldPrefixes; SetStandaloneUnix(false) })
	home := t.TempDir()
	pkgDir := filepath.Join(home, ".oc2", "node_modules", "@opencode", "cli")
	binDir := filepath.Join(home, ".local", "bin")
	for _, dir := range []string{filepath.Join(pkgDir, "bin"), binDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"@opencode/cli","version":"2.2.5","bin":{"opencode":"./bin/opencode.exe"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(pkgDir, "bin", "opencode.exe")
	link := filepath.Join(binDir, "opencode")
	if err := os.Symlink(program, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, output, want string
	}{
		{"worker environment has no version", "if [ \"$CI\" = 1 ]; then exit 0; fi\necho 'opencode v2.2.5'", "2.2.5"},
		{"live version wins", "echo 'opencode v2.2.6'", "2.2.6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(program, []byte("#!/bin/sh\n"+tc.output+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			got, reason := DiscoverUnixAgentVersion(context.Background(), home, "opencode", true)
			if got != tc.want || reason != "" {
				t.Fatalf("version = %q (%s), want %q", got, reason, tc.want)
			}
		})
	}
	if err := os.WriteFile(program, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "package.json"), []byte(`{"name":"@opencode/cli","version":"2.2.5","bin":{"other":"./bin/opencode.exe"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, reason := DiscoverUnixAgentVersion(context.Background(), home, "opencode", true); got != "" || !UnixAgentInstalledWithoutVersion(reason) {
		t.Fatalf("unrelated package bin entry certified version %q (%s)", got, reason)
	}
}

func TestUserNPMRCPrefix(t *testing.T) {
	home := t.TempDir()
	for content, want := range map[string]string{
		"prefix=~/.npm-packages\n":            filepath.Join(home, ".npm-packages"),
		"prefix = \"/opt/team/npm\"\n":        "/opt/team/npm",
		"prefix=$HOME/a\nprefix=${HOME}/b\n":  filepath.Join(home, "b"),
		"prefix=relative/dir\n":               "",
		"prefix=/\n":                          "",
		"registry=https://registry.example\n": "",
	} {
		if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := userNPMRCPrefix(home); got != want {
			t.Errorf("userNPMRCPrefix(%q) = %q, want %q", content, got, want)
		}
	}
}

func TestDiscoverUnixAmpNestedGlobalPackage(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("extended discovery runs in the per-user worker")
	}
	SetStandaloneUnix(true)
	t.Cleanup(func() { SetStandaloneUnix(false) })
	home := t.TempDir()
	packageDir := filepath.Join(home, ".npm-packages", "lib", "node_modules", "@sourcegraph", "amp", "node_modules", "@ampcode", "cli")
	if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte("prefix=~/.npm-packages\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeTestPackage(t, packageDir, "@ampcode/cli", "0.0.1796256079")
	if got, reason := DiscoverUnixAgentVersion(context.Background(), home, "amp", false); got != "0.0.1796256079" || reason != "" {
		t.Fatalf("nested Amp version = %q (%s)", got, reason)
	}
}

func TestDiscoverUnixAmpReportsFailedVersionProbe(t *testing.T) {
	oldPrefixes := machinePrefixes
	machinePrefixes = func() []string { return nil }
	t.Cleanup(func() { machinePrefixes = oldPrefixes })
	home := t.TempDir()
	binDir := filepath.Join(home, ".npm-global", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "amp"), []byte("#!/bin/sh\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldDelay := unixAgentVersionRetryDelay
	unixAgentVersionRetryDelay = 0
	t.Cleanup(func() { unixAgentVersionRetryDelay = oldDelay })
	version, reason := DiscoverUnixAgentVersion(context.Background(), home, "amp", true)
	if version != "" || !strings.Contains(reason, "version command failed after retries") {
		t.Fatalf("failed Amp probe = %q (%s)", version, reason)
	}
}

// GAP-0066: Amp installed under a custom global npm prefix (e.g. /opt/dc-agents)
// symlinked into /usr/local/bin/amp must resolve its package.json metadata
// through the symlink chain without relying on defaultMachinePrefixes alone.
func TestDiscoverUnixAgentVersionAmpSymlinkedCustomPrefix(t *testing.T) {
	home := t.TempDir()
	usrLocal := filepath.Join(home, "usr-local")
	optAgents := filepath.Join(home, "opt-dc-agents")
	cliDir := filepath.Join(optAgents, "lib", "node_modules", "@sourcegraph", "amp", "node_modules", "@ampcode", "cli")
	for _, dir := range []string{
		filepath.Join(usrLocal, "bin"),
		filepath.Join(optAgents, "bin"),
		filepath.Join(cliDir, "bin"),
		home,
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cliDir, "package.json"),
		[]byte(`{"name":"@ampcode/cli","version":"0.0.1796256079-g50c8f0","bin":{"amp":"bin/amp.exe"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliDir, "bin", "amp"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("amp", filepath.Join(cliDir, "bin", "amp.exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../lib/node_modules/@sourcegraph/amp/node_modules/@ampcode/cli/bin/amp.exe", filepath.Join(optAgents, "bin", "amp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(optAgents, "bin", "amp"), filepath.Join(usrLocal, "bin", "amp")); err != nil {
		t.Fatal(err)
	}

	origPrefixes := machinePrefixes
	machinePrefixes = func() []string { return []string{usrLocal} }
	t.Cleanup(func() { machinePrefixes = origPrefixes })

	// Static discovery (allowExec=false) must find the version via the symlink prefix.
	ver, reason := DiscoverUnixAgentVersion(context.Background(), home, "amp", false)
	if ver != "0.0.1796256079-g50c8f0" || reason != "" {
		t.Fatalf("DiscoverUnixAgentVersion(allowExec=false) = (%q, %q), want (0.0.1796256079-g50c8f0, empty)", ver, reason)
	}
	// linkedUnixPackageVersion must also accept the bin/amp.exe -> bin/amp symlink target.
	if linked := linkedUnixPackageVersion(home, filepath.Join(usrLocal, "bin", "amp"), "@ampcode/cli"); linked != "0.0.1796256079-g50c8f0" {
		t.Fatalf("linkedUnixPackageVersion = %q, want 0.0.1796256079-g50c8f0", linked)
	}
}

// GAP-0066: When --version runs under ProtectHome=read-only, writable scratch
// HOME and XDG_* directories prevent Bun-based CLIs (such as amp --version)
// from crashing with EROFS on $HOME/.cache/amp, and are cleaned up afterward.
func TestExecUnixAgentVersionWritableScratchEnvUnderReadOnlyHome(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "ro-home")
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(home, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o755) })
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "scratch-home.txt")
	script := filepath.Join(binDir, "amp")
	body := `#!/bin/sh
set -eu
mkdir -p "$HOME/.cache/amp" "$XDG_CACHE_HOME/amp" "$XDG_CONFIG_HOME/amp" "$XDG_STATE_HOME/amp"
chmod 700 "$HOME/.cache/amp" "$XDG_CACHE_HOME/amp"
printf "%s" "$HOME" > ` + marker + `
echo "0.0.1796256079-g50c8f0 (released 2026-12-03T00:01:19.000Z, 5d ago)"
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	ver, reason := execUnixAgentVersionWithReason(context.Background(), script, home, "")
	if ver != "0.0.1796256079-g50c8f0" || reason != "" {
		t.Fatalf("execUnixAgentVersionWithReason = (%q, %q), want (0.0.1796256079-g50c8f0, empty)", ver, reason)
	}
	scratchHome, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if string(scratchHome) == home {
		t.Fatalf("probe ran with read-only HOME=%q instead of scratch dir", home)
	}
	if _, err := os.Stat(string(scratchHome)); !os.IsNotExist(err) {
		t.Fatalf("scratch dir %q was not cleaned up after probe", string(scratchHome))
	}
}
