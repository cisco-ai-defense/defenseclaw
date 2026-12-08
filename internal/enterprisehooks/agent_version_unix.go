//go:build !windows

// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package enterprisehooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentprobe"
	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	"github.com/defenseclaw/defenseclaw/internal/processutil"
	"github.com/defenseclaw/defenseclaw/internal/unixidentity"
)

// unixUntrustedCandidateNote marks an installed CLI that discovery deliberately
// did not run because another account could replace it.
const unixUntrustedCandidateNote = " (not run: accounts other than root and this user can change it; use a root-owned agent_prefixes path)"

// Unix agent-version discovery for the standalone enumerator.
//
// DiscoverUnixAgentVersion runs inside the per-user apply-target worker
// with the target user's credentials, so reading package metadata under
// the user's home and executing `<cli> --version` happen with that user's
// permissions — never root's. DiscoverUnixMachineAgentVersion runs as root
// but trusts only root-owned, non-writable machine-scoped metadata; it
// lets the enumerator defer a row for a user whose home does not exist
// yet when the agent is installed machine-wide.

const (
	unixAgentVersionMaxBytes = 64 << 10
	unixAgentVersionMaxRunes = 128
	unixAgentVersionTimeout  = 5 * time.Second
	unixAgentVersionOutput   = 512
)

// TrustedBinPrefixesEnv lists extra administrator-controlled install
// prefixes (colon-separated) whose bin/ and lib/node_modules/ the
// discovery searches, e.g. an MDM-managed /opt/agents.
const TrustedBinPrefixesEnv = "DEFENSECLAW_TRUSTED_BIN_PREFIXES"

var unixAgentSemver = lazyregexp.New(`^[0-9]+\.[0-9]+(\.[0-9]+)?([.+-][0-9A-Za-z.+-]*)?$`)

// unixAgentProbe describes where a connector's CLI leaves metadata.
type unixAgentProbe struct {
	npmPackages []string // package names, checked for a matching "name"
	versionDirs []string // home-relative dirs whose children are version-named
	binaries    []string // CLI names for the `--version` fallback
	// stateEnv names the variable that relocates the agent state directory.
	// The probe points it at a private scratch directory: the enumerator
	// sees homes read-only, and some agents (Hermes) refuse to print their
	// version when they cannot take a lock in their state directory.
	stateEnv string
	// stamp is a home-relative JSON install stamp that records the release
	// ("displayVersion", else "baseVersion"), for CLIs that no longer print a
	// version outside their own environment: a current Hermes refuses
	// --version when no dependency environment is committed for the install
	// the probe's scratch HERMES_HOME points at. Reading the stamp executes
	// nothing.
	stamp string
}

var unixAgentProbes = map[string]unixAgentProbe{
	"codex": {npmPackages: []string{"@openai/codex"}, binaries: []string{"codex"}},
	// Claude Desktop's embedded build is a desktop surface
	// (DiscoverUnixAgentSurfaces), not the CLI.
	"claudecode": {npmPackages: []string{"@anthropic-ai/claude-code"}, versionDirs: []string{".local/share/claude/versions"}, binaries: []string{"claude"}},
	"cursor":     {versionDirs: []string{".local/share/cursor-agent/versions"}, binaries: []string{"cursor-agent", "agent"}},
	"copilot":    {npmPackages: []string{"@github/copilot"}, binaries: []string{"copilot"}},
	"opencode":   {npmPackages: []string{"@opencode/cli"}, binaries: []string{"opencode"}},
	"amp":        {npmPackages: []string{"@ampcode/cli", "@sourcegraph/amp"}, binaries: []string{"amp"}},
	"devin":      {binaries: []string{"devin"}},
	"hermes":     {binaries: []string{"hermes"}, stateEnv: "HERMES_HOME", stamp: ".hermes/hermes-agent/install-stamp.json"},
	// "antigravity" is the IDE launcher, a desktop surface that is never
	// run (DiscoverUnixAgentSurfaces).
	"antigravity": {binaries: []string{"agy"}},
	"kiro":        {binaries: []string{"kiro-cli"}},
}

// UnixAgentProbeKnown reports whether discovery knows connector.
func UnixAgentProbeKnown(connector string) bool {
	_, ok := unixAgentProbes[strings.ToLower(strings.TrimSpace(connector))]
	return ok
}

// userNodePrefixes lists the per-user npm-style install prefixes. In the
// standalone per-user worker it adds npm's common custom prefixes and the
// one ~/.npmrc names, yarn classic, pnpm, each installed Node of nvm, fnm,
// asdf and mise (newest first) and Linuxbrew. Those need reads inside the
// home, so they are searched only by a process running as the target user
// (the worker); other callers keep the original fixed list. A prefix
// outside the home (the shared /home/linuxbrew/.linuxbrew, an ~/.npmrc
// prefix elsewhere) belongs to whoever installed it, so discovery reads it
// only when unixDiscoveryCandidateTrusted admits it.
func userNodePrefixes(home string) []string {
	prefixes, _ := userNodePrefixesBounded(home, unixVersionedPrefixLimit)
	return prefixes
}

// userNodePrefixesBounded is userNodePrefixes with at most limit installed
// Node versions per version manager; truncated reports that a manager
// holds more, so a caller that must see every copy can say so.
func userNodePrefixesBounded(home string, limit int) (prefixes []string, truncated bool) {
	prefixes = []string{
		filepath.Join(home, ".npm-global"),
		filepath.Join(home, ".local"),
		filepath.Join(home, ".bun", "install", "global"),
		filepath.Join(home, ".volta", "tools", "image"),
	}
	if !unixUserDiscoveryExtended() {
		return prefixes, false
	}
	if prefix := userNPMRCPrefix(home); prefix != "" {
		prefixes = append(prefixes, prefix)
	}
	prefixes = append(prefixes,
		filepath.Join(home, ".npm-packages"),
		filepath.Join(home, ".config", "yarn", "global"),
	)
	for _, pattern := range userVersionedNodePrefixPatterns(home) {
		dirs, more := versionedDirs(pattern, limit)
		prefixes = append(prefixes, dirs...)
		truncated = truncated || more
	}
	return append(prefixes,
		filepath.Join(home, ".linuxbrew"),
		"/home/linuxbrew/.linuxbrew",
	), truncated
}

// unixUserDiscoveryExtended reports whether discovery may look through the
// home for version-manager installs: only the standalone profile's per-user
// worker, which runs as the target user, never a root process.
var unixUserDiscoveryExtended = func() bool {
	return StandaloneUnix() && os.Geteuid() != 0
}

// unixVersionedPrefixLimit bounds the installed Node versions searched per
// version manager.
const unixVersionedPrefixLimit = 16

// userVersionedNodePrefixPatterns are globs whose matches are Node install
// prefixes (bin/ and lib/node_modules/ below them) or pnpm global
// directories (node_modules/ below them).
func userVersionedNodePrefixPatterns(home string) []string {
	return []string{
		filepath.Join(home, ".nvm", "versions", "node", "*"),
		filepath.Join(home, ".local", "share", "fnm", "node-versions", "*", "installation"),
		filepath.Join(home, "Library", "Application Support", "fnm", "node-versions", "*", "installation"),
		filepath.Join(home, ".fnm", "node-versions", "*", "installation"),
		filepath.Join(home, ".asdf", "installs", "nodejs", "*"),
		filepath.Join(home, ".local", "share", "mise", "installs", "node", "*"),
		filepath.Join(home, ".local", "share", "pnpm", "global", "*"),
		filepath.Join(home, "Library", "pnpm", "global", "*"),
	}
}

// newestVersionedDirs expands pattern to real directories, newest version
// first (the version is the first path element the wildcard matched,
// "v22.11.0" or "22.11.0"), at most limit of them.
func newestVersionedDirs(pattern string, limit int) []string {
	dirs, _ := versionedDirs(pattern, limit)
	return dirs
}

// versionedDirs is newestVersionedDirs that also reports whether more than
// limit directories matched.
func versionedDirs(pattern string, limit int) ([]string, bool) {
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return nil, false
	}
	star := strings.Index(pattern, "*")
	versionOf := func(match string) string {
		rest := match[star:]
		if i := strings.IndexRune(rest, filepath.Separator); i >= 0 {
			rest = rest[:i]
		}
		return strings.TrimPrefix(rest, "v")
	}
	var dirs []string
	for _, match := range matches {
		if info, err := os.Lstat(match); err == nil && info.IsDir() {
			dirs = append(dirs, match)
		}
	}
	sort.SliceStable(dirs, func(i, j int) bool { return compareUnixVersions(versionOf(dirs[i]), versionOf(dirs[j])) > 0 })
	if len(dirs) > limit {
		return dirs[:limit], true
	}
	return dirs, false
}

// userNPMRCPrefix returns the npm global prefix set in ~/.npmrc
// ("prefix=~/.npm-packages", "prefix=${HOME}/tools"), or "".
func userNPMRCPrefix(home string) string {
	path := filepath.Join(home, ".npmrc")
	// A regular file only, opened without following a link or blocking on
	// a FIFO, so the file cannot stall discovery.
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(file, unixAgentVersionMaxBytes+1))
	if err != nil || len(data) > unixAgentVersionMaxBytes {
		return ""
	}
	prefix := ""
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.TrimSpace(key) != "prefix" {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch {
		case strings.HasPrefix(value, "~/"):
			value = filepath.Join(home, value[2:])
		case strings.HasPrefix(value, "${HOME}/"):
			value = filepath.Join(home, strings.TrimPrefix(value, "${HOME}/"))
		case strings.HasPrefix(value, "$HOME/"):
			value = filepath.Join(home, strings.TrimPrefix(value, "$HOME/"))
		}
		prefix = value // the last assignment wins, as in npm
	}
	if prefix == "" || !filepath.IsAbs(prefix) || strings.ContainsAny(prefix, "\x00:") || filepath.Clean(prefix) == "/" {
		return ""
	}
	return filepath.Clean(prefix)
}

// machinePrefixes lists machine-wide install prefixes; tests replace it so
// the developer's own installs do not leak into assertions.
var machinePrefixes = defaultMachinePrefixes

func defaultMachinePrefixes() []string {
	prefixes := []string{"/usr/local", "/usr", "/opt/homebrew"}
	for _, extra := range filepath.SplitList(os.Getenv(TrustedBinPrefixesEnv)) {
		extra = filepath.Clean(strings.TrimSpace(extra))
		if filepath.IsAbs(extra) && extra != "/" {
			prefixes = append(prefixes, extra)
		}
	}
	return prefixes
}

func nodeModulesPackage(prefix, pkg string) []string {
	// npm uses <prefix>/lib/node_modules; bun's global dir is itself
	// node_modules-rooted.
	paths := []string{
		filepath.Join(prefix, "lib", "node_modules", filepath.FromSlash(pkg), "package.json"),
		filepath.Join(prefix, "node_modules", filepath.FromSlash(pkg), "package.json"),
	}
	if pkg == "@ampcode/cli" {
		// npm -g @sourcegraph/amp installs the CLI inside the wrapper package.
		for _, root := range []string{"lib/node_modules", "node_modules"} {
			paths = append(paths, filepath.Join(prefix, root, "@sourcegraph", "amp", "node_modules", "@ampcode", "cli", "package.json"))
		}
	}
	return paths
}

// linkedUnixPrefixPrefixes extracts ancestor install prefixes from a symlinked
// CLI candidate (for example /usr/local/bin/amp -> /opt/dc-agents/bin/amp ->
// ../lib/node_modules/@sourcegraph/amp/node_modules/@ampcode/cli/bin/amp.exe).
// Both intermediate symlink hops whose parent directory is "bin" and any
// ancestor above a "lib/node_modules" or "node_modules" segment are returned.
func linkedUnixPrefixPrefixes(candidate string) []string {
	seen := map[string]bool{}
	var prefixes []string
	add := func(prefix string) {
		prefix = filepath.Clean(prefix)
		if filepath.IsAbs(prefix) && prefix != "/" && !seen[prefix] {
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
		}
	}
	cur := candidate
	for hops := 0; hops < 8; hops++ {
		link, err := os.Readlink(cur)
		if err != nil {
			break
		}
		if !filepath.IsAbs(link) {
			link = filepath.Join(filepath.Dir(cur), link)
		}
		link = filepath.Clean(link)
		if filepath.Base(filepath.Dir(link)) == "bin" {
			add(filepath.Dir(filepath.Dir(link)))
		}
		cur = link
	}
	if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
		if filepath.Base(filepath.Dir(resolved)) == "bin" {
			add(filepath.Dir(filepath.Dir(resolved)))
		}
		slashed := filepath.ToSlash(resolved)
		for _, marker := range []string{"/lib/node_modules/", "/node_modules/"} {
			if idx := strings.Index(slashed, marker); idx > 0 {
				add(filepath.FromSlash(slashed[:idx]))
			}
		}
	}
	return prefixes
}

// DiscoverUnixAgentVersion finds connector's installed version for home.
// allowExec enables the `--version` fallback; callers set it only when
// already running with the target user's credentials.
func DiscoverUnixAgentVersion(ctx context.Context, home, connector string, allowExec bool) (string, string) {
	version, reason, _ := DiscoverUnixAgentVersionFrom(ctx, home, connector, allowExec)
	return version, reason
}

// DiscoverUnixAgentVersionFrom is DiscoverUnixAgentVersion plus the
// executable whose `--version` run supplied the version. The source is empty
// when the version came from package metadata, a stamp or a linked package,
// or when there is no version: only a live run of one CLI proves that this CLI
// is the copy the version describes (see carryVerifiedAgentVersions).
func DiscoverUnixAgentVersionFrom(ctx context.Context, home, connector string, allowExec bool) (version, reason, source string) {
	return discoverUnixAgentVersion(ctx, home, connector, allowExec, true)
}

// DiscoverUnixAgentVersionInAccountHome runs a version command with the
// account's normal state location. Managed discovery uses this for Hermes so
// a running version command has the same home as an ordinary session. If its
// state is busy or read-only, retry with isolated state before trusting an
// install stamp that may describe an older CLI.
func DiscoverUnixAgentVersionInAccountHome(ctx context.Context, home, connector string) (string, string) {
	version, reason, _ := DiscoverUnixAgentVersionInAccountHomeFrom(ctx, home, connector)
	return version, reason
}

// DiscoverUnixAgentVersionInAccountHomeFrom is
// DiscoverUnixAgentVersionInAccountHome plus the executable that supplied the
// version (see DiscoverUnixAgentVersionFrom).
func DiscoverUnixAgentVersionInAccountHomeFrom(ctx context.Context, home, connector string) (version, reason, source string) {
	return discoverUnixAgentVersion(ctx, home, connector, true, false)
}

func discoverUnixAgentVersion(ctx context.Context, home, connector string, allowExec, isolateState bool) (version, reason, source string) {
	connector = strings.ToLower(strings.TrimSpace(connector))
	probe, ok := unixAgentProbes[connector]
	if !ok {
		return "", fmt.Sprintf("no version probe for connector %s", connector), ""
	}
	home = filepath.Clean(home)
	userPrefixes := userNodePrefixes(home)
	for _, pkg := range probe.npmPackages {
		prefixes := userPrefixes
		if unixUserDiscoveryExtended() {
			// Volta keeps each global package in its own image.
			prefixes = append([]string{filepath.Join(home, ".volta", "tools", "image", "packages", filepath.FromSlash(pkg))}, prefixes...)
		}
		allPrefixes := append(append([]string{}, prefixes...), machinePrefixes()...)
		if connector == "claudecode" {
			allPrefixes = append(allPrefixes, filepath.Join(home, ".claude", "local"))
		}
		for _, prefix := range allPrefixes {
			for _, candidate := range nodeModulesPackage(prefix, pkg) {
				if !unixDiscoveryCandidateTrusted(home, candidate) {
					continue
				}
				if version, ok := readUnixPackageVersion(candidate, pkg, false); ok {
					return version, "", ""
				}
			}
		}
	}
	for _, dir := range probe.versionDirs {
		if version := newestVersionDir(filepath.Join(home, filepath.FromSlash(dir))); version != "" {
			return version, "", ""
		}
	}
	stampVersion := ""
	if probe.stamp != "" {
		stamp := filepath.Join(home, filepath.FromSlash(probe.stamp))
		if unixDiscoveryCandidateTrusted(home, stamp) {
			stampVersion = readUnixInstallStampVersion(stamp)
		}
	}
	if !allowExec {
		for _, binary := range probe.binaries {
			for _, candidate := range unixAgentBinaryCandidates(home, binary) {
				if !unixDiscoveryCandidateTrusted(home, candidate) {
					continue
				}
				for _, pkg := range probe.npmPackages {
					if version := linkedUnixPackageVersion(home, candidate, pkg); version != "" {
						return version, "", ""
					}
				}
			}
		}
		if stampVersion != "" {
			return stampVersion, "", ""
		}
		return "", fmt.Sprintf("no %s package metadata under this home", connector), ""
	}
	installedAt, installedNote := "", ""
	stateEnv := probe.stateEnv
	if !isolateState {
		stateEnv = ""
	}
	for index, binary := range probe.binaries {
		for _, candidate := range unixAgentBinaryCandidates(home, binary) {
			// A CLI outside the home that another account can change is
			// never run as this user: whoever controls it would run code as
			// every enrolled user on every enumeration cycle.
			trusted := unixDiscoveryCandidateTrusted(home, candidate)
			if trusted {
				version, failure := execUnixAgentVersionWithReason(ctx, candidate, home, stateEnv)
				if version != "" {
					return version, "", candidate
				}
				if index == 0 && installedAt == "" && unixAgentExecutablePresent(candidate) && failure != "" {
					installedNote = " (version probe: " + failure + ")"
				}
				if !isolateState && probe.stateEnv != "" && ctx.Err() == nil {
					if version := execUnixAgentVersion(ctx, candidate, home, probe.stateEnv); version != "" {
						return version, "", candidate
					}
				}
				// A user can install an npm CLI under an arbitrary prefix and
				// link its bin entry into a searched directory. If the bounded
				// live probe did not answer, use the linked package's version.
				for _, pkg := range probe.npmPackages {
					if version := linkedUnixPackageVersion(home, candidate, pkg); version != "" {
						return version, "", ""
					}
				}
			}
			// Only the connector's own CLI name counts as evidence of an
			// install; a generic alias ("agent") could be anything.
			if index == 0 && installedAt == "" && unixAgentExecutablePresent(candidate) {
				installedAt = candidate
				if !trusted {
					installedNote = unixUntrustedCandidateNote
				}
			}
		}
	}
	// A managed Hermes CLI whose live version could not be read cannot use
	// the stamp as contract evidence: the installed CLI may have changed
	// since the installer last wrote it (GAP-1274). Metadata remains useful
	// when there is no CLI to query and for the existing isolated callers.
	if stampVersion != "" && (installedAt == "" || isolateState) {
		return stampVersion, "", ""
	}
	if installedAt != "" {
		return "", UnixAgentUnversionedReasonPrefix + installedAt + installedNote, ""
	}
	return "", fmt.Sprintf("no %s installation found for this user", connector), ""
}

// linkedUnixPackageVersion accepts metadata only from the package whose bin
// entry the discovered link actually names. It keeps custom npm prefixes in
// the same bounded, per-user metadata path as the known prefixes.
func linkedUnixPackageVersion(home, candidate, pkg string) string {
	info, err := os.Lstat(candidate)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return ""
	}
	target, err := filepath.EvalSymlinks(candidate)
	if err != nil || !unixDiscoveryCandidateTrusted(home, target) {
		return ""
	}
	candidates := []string{}
	if filepath.Base(filepath.Dir(target)) == "bin" {
		candidates = append(candidates, filepath.Join(filepath.Dir(filepath.Dir(target)), "package.json"))
	}
	for _, prefix := range linkedUnixPrefixPrefixes(candidate) {
		candidates = append(candidates, nodeModulesPackage(prefix, pkg)...)
	}
	seen := map[string]bool{}
	for _, metadata := range candidates {
		metadata = filepath.Clean(metadata)
		if seen[metadata] || !unixDiscoveryCandidateTrusted(home, metadata) {
			continue
		}
		seen[metadata] = true
		packageDir := filepath.Dir(metadata)
		parsed, ok := readUnixPackageJSON(metadata, false)
		if !ok || parsed.Name != pkg || !validUnixAgentVersion(strings.TrimSpace(parsed.Version)) {
			continue
		}
		var bins map[string]string
		bin := ""
		if json.Unmarshal(parsed.Bin, &bins) == nil {
			bin = bins[filepath.Base(candidate)]
		} else if filepath.Base(candidate) == filepath.Base(pkg) {
			// npm also accepts a single bin path named after the package.
			_ = json.Unmarshal(parsed.Bin, &bin)
		}
		if bin == "" {
			continue
		}
		binPath := filepath.Clean(filepath.Join(packageDir, filepath.FromSlash(bin)))
		if binPath != target {
			resolvedBin, err := filepath.EvalSymlinks(binPath)
			if err != nil || resolvedBin != target {
				continue
			}
		}
		return strings.TrimSpace(parsed.Version)
	}
	return ""
}

// UnixAgentInstalledWithoutVersion reports whether a discovery reason names
// an installed agent whose version could not be read.
func UnixAgentInstalledWithoutVersion(reason string) bool {
	return strings.HasPrefix(reason, UnixAgentUnversionedReasonPrefix)
}

// DiscoverUnixAgentVersionStatically is DiscoverUnixAgentVersion without
// the `--version` fallback: it reads package metadata and, when there is
// none, reports the connector's own CLI found in the user's install
// locations as installed without a readable version. Nothing is executed,
// so it is safe in a home other users can write, where a CLI could have
// been planted.
func DiscoverUnixAgentVersionStatically(ctx context.Context, home, connector string) (string, string) {
	version, reason := DiscoverUnixAgentVersion(ctx, home, connector, false)
	if version != "" {
		return version, ""
	}
	probe, ok := unixAgentProbes[strings.ToLower(strings.TrimSpace(connector))]
	if !ok || len(probe.binaries) == 0 {
		return "", reason
	}
	for _, candidate := range unixAgentBinaryCandidates(filepath.Clean(home), probe.binaries[0]) {
		if unixAgentExecutablePresent(candidate) {
			return "", UnixAgentUnversionedReasonPrefix + candidate
		}
	}
	return "", reason
}

func unixAgentExecutablePresent(candidate string) bool {
	info, err := os.Stat(candidate)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

// unixAdminPrefixRoots hold administrator install prefixes
// (<root>/<name>/bin/<cli>) that discovery searches only when
// enrollment.agent_prefixes names them; tests replace it.
var unixAdminPrefixRoots = []string{"/opt"}

// UnixAgentOutsideDiscovery returns connector's CLI when it is installed in
// an administrator prefix under /opt that discovery does not search, and
// that prefix. The enumerator reports such an agent as unprotected and names
// the setting that adds the prefix, instead of saying nothing while users
// run it without DefenseClaw hooks. Nothing is executed. Safe as root.
func UnixAgentOutsideDiscovery(connector string) (binary, prefix string) {
	probe, ok := unixAgentProbes[strings.ToLower(strings.TrimSpace(connector))]
	if !ok || len(probe.binaries) == 0 {
		return "", ""
	}
	searched := map[string]bool{}
	for _, known := range machinePrefixes() {
		searched[filepath.Clean(known)] = true
	}
	for _, root := range unixAdminPrefixRoots {
		matches, _ := filepath.Glob(filepath.Join(root, "*", "bin", probe.binaries[0]))
		sort.Strings(matches)
		for _, match := range matches {
			candidatePrefix := filepath.Dir(filepath.Dir(match))
			if searched[candidatePrefix] || !unixAgentExecutablePresent(match) {
				continue
			}
			return match, candidatePrefix
		}
	}
	return "", ""
}

// DiscoverUnixMachineAgentVersion reads only root-owned, non-writable
// machine-scoped package metadata. Safe to call as root.
func DiscoverUnixMachineAgentVersion(connector string) string {
	probe, ok := unixAgentProbes[strings.ToLower(strings.TrimSpace(connector))]
	if !ok {
		return ""
	}
	prefixes := append([]string{}, machinePrefixes()...)
	for _, binary := range probe.binaries {
		for _, dir := range unixMachineAgentBinDirs() {
			binCandidate := filepath.Join(dir, binary)
			if !unixPathTrustedFor(binCandidate, 0) {
				continue
			}
			prefixes = append(prefixes, linkedUnixPrefixPrefixes(binCandidate)...)
		}
	}
	for _, pkg := range probe.npmPackages {
		seenPrefix := map[string]bool{}
		for _, prefix := range prefixes {
			prefix = filepath.Clean(prefix)
			if seenPrefix[prefix] {
				continue
			}
			seenPrefix[prefix] = true
			for _, candidate := range nodeModulesPackage(prefix, pkg) {
				if version, ok := readUnixPackageVersion(candidate, pkg, true); ok {
					return version
				}
			}
		}
	}
	return ""
}

func unixAgentBinaryCandidates(home, binary string) []string {
	dirs := unixAgentDiscoveryDirs(home)
	candidates := make([]string, 0, len(dirs)+2)
	if binary == "claude" {
		candidates = append(candidates, filepath.Join(home, ".claude", "local", "claude"))
	}
	for _, dir := range dirs {
		candidates = append(candidates, filepath.Join(dir, binary))
	}
	if unixAgentAppBundleGOOS == "darwin" {
		if relative := unixAgentAppBundleBinaries[binary]; relative != "" {
			candidates = append(candidates,
				filepath.Join(home, "Applications", relative),
				filepath.Join("/Applications", relative),
			)
		}
	}
	return candidates
}

// unixAgentAppBundleBinaries are CLIs that macOS installs inside an app
// bundle. Kiro CLI.app keeps kiro-cli in Contents/MacOS, and a bin
// directory links to it only after the user runs the app's shell setup.
// Until then the user can still start the bundle's binary, so discovery
// looks in the bundle too: the user's ~/Applications first, then
// /Applications.
var unixAgentAppBundleBinaries = map[string]string{
	"kiro-cli": filepath.Join("Kiro CLI.app", "Contents", "MacOS", "kiro-cli"),
}

// unixAgentAppBundleGOOS selects the app bundle candidates; tests set it.
var unixAgentAppBundleGOOS = runtime.GOOS

// UnixAgentSearchDirs lists fixed directories agent discovery looks in for
// home, per-user install locations first, then the machine prefixes. It
// never touches the filesystem, so a root parent can use it to build the
// worker's PATH. The standalone profile adds the fixed bin and shim
// directories of Volta, pnpm, yarn, fnm, asdf, mise and Linuxbrew.
func UnixAgentSearchDirs(home string) []string {
	return append(unixUserAgentBinDirs(home, false), unixMachineAgentBinDirs()...)
}

// UnixAgentSearchDirsFor is UnixAgentSearchDirs for account uid. In the
// standalone profile it leaves out a machine directory outside the home
// that unixPathTrustedFor does not admit for uid, as discovery does, so the
// per-user worker never finds an agent there that another account could
// have replaced.
func UnixAgentSearchDirsFor(home string, uid int) []string {
	dirs := unixUserAgentBinDirs(home, false)
	for _, dir := range unixMachineAgentBinDirs() {
		if StandaloneUnix() && !unixPathTrustedFor(dir, uid) {
			continue
		}
		dirs = append(dirs, dir)
	}
	return dirs
}

// unixAgentDiscoveryDirs adds, for the per-user worker, the bin directories
// found by reading the home: the npm prefix in ~/.npmrc and each installed
// Node of nvm, fnm, asdf and mise.
func unixAgentDiscoveryDirs(home string) []string {
	return append(unixUserAgentBinDirs(home, unixUserDiscoveryExtended()), unixMachineAgentBinDirs()...)
}

func unixUserAgentBinDirs(home string, readHome bool) []string {
	dirs := []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".npm-global", "bin"),
		filepath.Join(home, ".bun", "bin"),
		filepath.Join(home, ".opencode", "bin"),
		filepath.Join(home, "bin"),
	}
	if !StandaloneUnix() {
		return dirs
	}
	if readHome {
		if prefix := userNPMRCPrefix(home); prefix != "" {
			dirs = append(dirs, filepath.Join(prefix, "bin"))
		}
	}
	dirs = append(dirs,
		filepath.Join(home, ".npm-packages", "bin"),
		filepath.Join(home, ".volta", "bin"),
		filepath.Join(home, ".local", "share", "pnpm"),
		filepath.Join(home, "Library", "pnpm"),
		filepath.Join(home, ".yarn", "bin"),
		filepath.Join(home, ".config", "yarn", "global", "node_modules", ".bin"),
		filepath.Join(home, ".local", "share", "fnm", "aliases", "default", "bin"),
		filepath.Join(home, ".asdf", "shims"),
		filepath.Join(home, ".local", "share", "mise", "shims"),
	)
	if readHome {
		for _, pattern := range userVersionedNodePrefixPatterns(home) {
			if strings.Contains(pattern, "pnpm") {
				continue // pnpm's global dirs hold packages, not binaries
			}
			for _, prefix := range newestVersionedDirs(pattern, unixVersionedPrefixLimit) {
				dirs = append(dirs, filepath.Join(prefix, "bin"))
			}
		}
	}
	return append(dirs,
		filepath.Join(home, ".linuxbrew", "bin"),
		"/home/linuxbrew/.linuxbrew/bin",
	)
}

func unixMachineAgentBinDirs() []string {
	var dirs []string
	for _, prefix := range machinePrefixes() {
		dirs = append(dirs, filepath.Join(prefix, "bin"))
	}
	return dirs
}

// readUnixInstallStampVersion reads the release from a bounded install
// stamp: its displayVersion ("0.21.5+8332.g3d304a1", the form --version
// prints) or, when that is not a usable version, its baseVersion.
func readUnixInstallStampVersion(path string) string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, unixAgentVersionMaxBytes+1))
	if err != nil || len(data) > unixAgentVersionMaxBytes {
		return ""
	}
	var stamp struct {
		DisplayVersion string `json:"displayVersion"`
		BaseVersion    string `json:"baseVersion"`
	}
	if json.Unmarshal(data, &stamp) != nil {
		return ""
	}
	for _, version := range []string{strings.TrimSpace(stamp.DisplayVersion), strings.TrimSpace(stamp.BaseVersion)} {
		if validUnixAgentVersion(version) {
			return version
		}
	}
	return ""
}

type unixPackageJSON struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	Bin     json.RawMessage `json:"bin"`
}

// readUnixPackageVersion reads a bounded package.json. When requireRoot is
// set every path element must be root-owned and not group/other writable.
func readUnixPackageVersion(path, wantName string, requireRoot bool) (string, bool) {
	parsed, ok := readUnixPackageJSON(path, requireRoot)
	if !ok || wantName != "" && strings.TrimSpace(parsed.Name) != wantName {
		return "", false
	}
	version := strings.TrimSpace(parsed.Version)
	if !validUnixAgentVersion(version) {
		return "", false
	}
	return version, true
}

func readUnixPackageJSON(path string, requireRoot bool) (unixPackageJSON, bool) {
	if requireRoot && !rootOwnedChain(path) {
		return unixPackageJSON{}, false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return unixPackageJSON{}, false
	}
	file, err := os.Open(path)
	if err != nil {
		return unixPackageJSON{}, false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, unixAgentVersionMaxBytes+1))
	if err != nil || len(data) > unixAgentVersionMaxBytes {
		return unixPackageJSON{}, false
	}
	var parsed unixPackageJSON
	if err := json.Unmarshal(data, &parsed); err != nil {
		return unixPackageJSON{}, false
	}
	return parsed, true
}

// unixDiscoveryUID is the account discovery reads and runs agent files for:
// the per-user worker runs with the target user's credentials. Tests
// replace it.
var unixDiscoveryUID = os.Geteuid

// unixDiscoveryCandidateTrusted reports whether discovery may read or run
// path for the target user. Files inside the user's home are the user's own.
// A candidate outside the home (the machine prefixes, agent_prefixes, the
// shared Linuxbrew prefix, an npm prefix set outside the home), or a home
// entry that links out of the home, is used only when unixPathTrustedFor
// admits it for the target uid.
func unixDiscoveryCandidateTrusted(home, path string) bool {
	uid := unixDiscoveryUID()
	home = filepath.Clean(home)
	if !pathInside(home, path) {
		return unixPathTrustedFor(path, uid)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return true // nothing there to run or read
	}
	if pathInside(home, resolved) {
		return true
	}
	if realHome, err := filepath.EvalSymlinks(home); err == nil && pathInside(realHome, resolved) {
		return true
	}
	return unixPathTrustedFor(resolved, uid)
}

// darwinAdminGroupGID is the macOS admin group. Its members can already act
// as root through sudo, so a folder they may write (/Applications,
// root:admin 0775, or a Homebrew prefix an administrator owns) lets no
// account change a path that it could not change as root anyway.
const darwinAdminGroupGID = 80

// unixPathTrustAdminGroup returns the group whose write access
// unixPathTrustedFor accepts, and whether there is one: the admin group on
// macOS, none on Linux (Linuxbrew and similar shared prefixes stay strict).
// A seam for tests.
var unixPathTrustAdminGroup = func() (uint32, bool) {
	return darwinAdminGroupGID, runtime.GOOS == "darwin"
}

// unixAdminGroupMember reports whether account uid is a member of group
// gid. A seam for tests.
var unixAdminGroupMember = func(uid, gid uint32) bool {
	account, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return false
	}
	member, err := unixidentity.AccountInGroup(context.Background(), account, int(gid))
	return err == nil && member
}

// UnixPathTrustedFor is unixPathTrustedFor for callers outside this package.
func UnixPathTrustedFor(path string, uid int) bool { return unixPathTrustedFor(path, uid) }

// unixPathTrustedFor resolves path one element at a time, following
// symbolic links as the kernel does, and admits it only when every
// directory it passes through, every link it follows and the final entry
// are owned by root or uid, and no directory or final entry is writable by
// group or others. No other account can then change what path names
// between the check and its use. On macOS an element of the admin group
// that others cannot write is also admitted when root, uid or an admin
// member owns it (unixPathTrustAdminGroup).
func unixPathTrustedFor(path string, uid int) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	const maxLinks = 40
	adminGID, adminGroup := unixPathTrustAdminGroup()
	adminMembers := map[uint32]bool{}
	adminMember := func(owner uint32) bool {
		member, seen := adminMembers[owner]
		if !seen {
			member = unixAdminGroupMember(owner, adminGID)
			adminMembers[owner] = member
		}
		return member
	}
	// trusted checks the owner and, for a directory or final entry
	// (checkMode), the write bits.
	trusted := func(info os.FileInfo, checkMode bool) bool {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return false
		}
		ownerTrusted := st.Uid == 0 || int64(st.Uid) == int64(uid)
		perm := info.Mode().Perm()
		if ownerTrusted && (!checkMode || perm&0o022 == 0) {
			return true
		}
		return adminGroup && st.Gid == adminGID && (!checkMode || perm&0o002 == 0) &&
			(ownerTrusted || adminMember(st.Uid))
	}
	root, err := os.Lstat("/")
	if err != nil || !trusted(root, true) {
		return false
	}
	current := "/"
	pending := strings.Split(filepath.Clean(path), "/")
	links := 0
	for len(pending) > 0 {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			// current is always a verified directory reached from "/", so
			// its parent was verified on the way down.
			current = filepath.Dir(current)
			continue
		}
		next := filepath.Join(current, name)
		info, err := os.Lstat(next)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !trusted(info, false) {
				return false
			}
			links++
			target, err := os.Readlink(next)
			if err != nil || target == "" || links > maxLinks {
				return false
			}
			if filepath.IsAbs(target) {
				current = "/"
			}
			pending = append(strings.Split(target, "/"), pending...)
			continue
		}
		if !trusted(info, true) {
			return false
		}
		if len(pending) > 0 && !info.IsDir() {
			return false
		}
		current = next
	}
	return true
}

func rootOwnedChain(path string) bool {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
			return false
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return false
		}
		if current == filepath.Dir(current) {
			return true
		}
	}
}

// unixVersionDirsMax bounds the entries read from one version folder.
const unixVersionDirsMax = 4096

// unixVersionDirs returns the semver-named children of dir, newest first,
// from at most unixVersionDirsMax entries. complete is false when dir holds
// more entries than are read (a newer version may be among those left out)
// or could not be listed for another reason than being absent or out of
// the account's reach.
func unixVersionDirs(dir string) (versions []string, complete bool) {
	entries, err := readUnixDirBounded(dir, unixVersionDirsMax)
	if err != nil {
		return nil, unixEntryAbsent(err)
	}
	complete = len(entries) <= unixVersionDirsMax
	if !complete {
		entries = entries[:unixVersionDirsMax]
	}
	for _, entry := range entries {
		if name := entry.Name(); validUnixAgentVersion(name) {
			versions = append(versions, name)
		}
	}
	sort.SliceStable(versions, func(i, j int) bool { return compareUnixVersions(versions[i], versions[j]) > 0 })
	return versions, complete
}

// newestVersionDir returns the highest semver-named child of dir among the
// entries unixVersionDirs reads (the CLI version probe, whose folders hold
// a handful of versions; the Claude Desktop surfaces, which decide
// coverage, use unixVersionDirs and report a folder over the bound).
func newestVersionDir(dir string) string {
	if versions, _ := unixVersionDirs(dir); len(versions) != 0 {
		return versions[0]
	}
	return ""
}

// CompareUnixAgentVersions orders two agent versions (ValidUnixAgentVersion)
// as the enumerator does: by major, minor and patch, then by text.
func CompareUnixAgentVersions(a, b string) int { return compareUnixVersions(a, b) }

func compareUnixVersions(a, b string) int {
	parse := func(v string) [3]int {
		var out [3]int
		core := v
		if i := strings.IndexAny(core, "+-"); i >= 0 {
			core = core[:i]
		}
		for i, part := range strings.SplitN(core, ".", 3) {
			n, _ := strconv.Atoi(part)
			out[i] = n
		}
		return out
	}
	pa, pb := parse(a), parse(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return strings.Compare(a, b)
}

func validUnixAgentVersion(version string) bool {
	if version == "" || len(version) > unixAgentVersionMaxRunes {
		return false
	}
	return unixAgentSemver.MatchString(version)
}

// ValidUnixAgentVersion reports whether version is a bounded, semver-like
// agent version exactly as discovery accepts it from package metadata. The
// root parent re-validates the worker's user-influenced answers with it.
func ValidUnixAgentVersion(version string) bool {
	return validUnixAgentVersion(version)
}

// ExtractUnixAgentVersion takes the first semver-looking token of a
// `--version` first line ("codex-cli 0.142.0", "2.1.187 (Claude Code)",
// "v1.4.2"). Only surrounding punctuation and a leading "v" are removed, so
// a prerelease that ends in "v" ("1.2.0-dev") keeps its last letter.
func ExtractUnixAgentVersion(line string) string {
	fields := strings.Fields(line)
	for i := range fields {
		token := strings.Trim(fields[i], "()[],")
		token = strings.Trim(strings.TrimPrefix(token, "v"), "()[],")
		if validUnixAgentVersion(token) {
			return token
		}
	}
	return ""
}

var errUnixAgentVersionOutput = errors.New("agent --version output exceeds bound")

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.limit {
		remaining := c.limit - c.buf.Len()
		if remaining > 0 {
			c.buf.Write(p[:remaining])
		}
		return 0, errUnixAgentVersionOutput
	}
	return c.buf.Write(p)
}

// unixAgentVersionAttemptTimeout bounds one `--version` run; tests shorten
// it.
var unixAgentVersionAttemptTimeout = unixAgentVersionTimeout

// unixAgentVersionRetryDelay is the wait before the first retry of a run that
// ended without a version and without timing out; the second retry waits
// twice as long. Tests shorten it.
var unixAgentVersionRetryDelay = 250 * time.Millisecond

// unixAgentVersionMaxAttempts is the most runs of one candidate per probe.
const unixAgentVersionMaxAttempts = 3

// execUnixAgentVersion runs candidate --version with a minimal environment
// and a timeout. The caller must already run as the target user. A run that
// times out is retried once at once: a cold start right after install, when
// the enumerator probes every connector for every user together, can take
// most of the timeout (agy took 4.85 s cold and 0.15 s warm), and the next
// cycle is five minutes away. A run that failed (exited with an error status,
// was killed, or printed nothing at all, as an agent can while the host is
// busy applying a policy change) is retried after a short wait, at most
// unixAgentVersionMaxAttempts runs in all and two timeouts, so a readable
// agent is not reported unverified for a moment's failure. A CLI that answers
// with something that is not a version is not run again.
func execUnixAgentVersion(ctx context.Context, candidate, home, stateEnv string) string {
	version, _ := execUnixAgentVersionWithReason(ctx, candidate, home, stateEnv)
	return version
}

// execUnixAgentVersionWithReason returns a bounded failure category for the
// unprotected-agent record. It never includes the command's output, which
// may contain credentials or account data.
func execUnixAgentVersionWithReason(ctx context.Context, candidate, home, stateEnv string) (string, string) {
	info, err := os.Stat(candidate)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", "executable is missing or cannot be run"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeouts := 0
	delay := unixAgentVersionRetryDelay
	for attempt := 0; attempt < unixAgentVersionMaxAttempts; attempt++ {
		version, run := runUnixAgentVersion(ctx, candidate, home, stateEnv)
		if version != "" {
			return version, ""
		}
		if ctx.Err() != nil {
			return "", "probe cancelled"
		}
		switch run {
		case unixVersionRunTimedOut:
			if timeouts++; timeouts >= 2 {
				return "", "version command timed out"
			}
			continue
		case unixVersionRunFailed:
		default:
			// The CLI answered with something that is not a version: it
			// will not answer differently a moment later.
			return "", "version command returned no usable version"
		}
		if attempt+1 == unixAgentVersionMaxAttempts {
			break
		}
		wait := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			wait.Stop()
			return "", "probe cancelled"
		case <-wait.C:
		}
		delay *= 2
	}
	return "", "version command failed after retries"
}

// unixVersionRun is how one `--version` run ended when it gave no version.
type unixVersionRun int

const (
	// unixVersionRunAnswered: the CLI ran and answered, with a version or
	// with something else.
	unixVersionRunAnswered unixVersionRun = iota
	// unixVersionRunTimedOut: the run hit its own timeout.
	unixVersionRunTimedOut
	// unixVersionRunFailed: the run could not start, exited with an error
	// status or was killed, or printed nothing.
	unixVersionRunFailed
)

// runUnixAgentVersion is one `--version` run and how it ended.
func runUnixAgentVersion(parent context.Context, candidate, home, stateEnv string) (version string, run unixVersionRun) {
	ctx, cancel := context.WithTimeout(parent, unixAgentVersionAttemptTimeout)
	defer cancel()
	scratch, err := os.MkdirTemp("", "dc-agent-probe-")
	if err != nil {
		return "", unixVersionRunFailed
	}
	defer os.RemoveAll(scratch)
	// Under systemd ProtectHome=read-only (defenseclaw-hook-enumerator.service),
	// user homes cannot be written. Bun-based CLIs (such as amp --version)
	// create/chmod cache dirs under XDG_CACHE_HOME / HOME and crash with EROFS
	// otherwise. Point XDG dirs (and HOME when the binary is outside the user
	// home or state is isolated) at the per-probe scratch directory.
	probeHome := home
	if stateEnv != "" || !pathInside(home, candidate) {
		probeHome = scratch
	}
	cmd := exec.CommandContext(ctx, candidate, "--version")
	cmd.Dir = probeHome
	cmd.Env = []string{
		"HOME=" + probeHome,
		"XDG_CACHE_HOME=" + filepath.Join(scratch, "cache"),
		"XDG_CONFIG_HOME=" + filepath.Join(scratch, "config"),
		"XDG_STATE_HOME=" + filepath.Join(scratch, "state"),
		"TMPDIR=" + scratch,
		"PATH=" + filepath.Dir(candidate) + ":/usr/bin:/bin",
		"LANG=C",
		"NO_COLOR=1",
		"TERM=dumb",
		"CI=1",
	}
	if stateEnv != "" {
		cmd.Env = append(cmd.Env, stateEnv+"="+scratch)
		if stateEnv == "HERMES_HOME" {
			cmd.Env = append(cmd.Env, agentprobe.EnvName+"="+agentprobe.Hermes)
		}
	}
	out := &cappedBuffer{limit: unixAgentVersionOutput}
	errOut := &cappedBuffer{limit: unixAgentVersionOutput}
	cmd.Stdout = out
	// Some agents (Hermes) print their version on stderr when stdout is
	// not a terminal; read it only when stdout names no version.
	cmd.Stderr = errOut
	cmd.WaitDelay = time.Second
	// The apply worker can end during an interrupted transaction. Keep the
	// version command tied to that worker so it cannot survive as an
	// unaccounted-for launch after its parent process disappears.
	runErr := processutil.RunTree(cmd)
	first, _, _ := strings.Cut(out.buf.String(), "\n")
	if version := ExtractUnixAgentVersion(first); version != "" {
		return version, unixVersionRunAnswered
	}
	first, _, _ = strings.Cut(errOut.buf.String(), "\n")
	if version := ExtractUnixAgentVersion(first); version != "" {
		return version, unixVersionRunAnswered
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "", unixVersionRunTimedOut
	case runErr != nil && !errors.Is(runErr, errUnixAgentVersionOutput):
		return "", unixVersionRunFailed
	case out.buf.Len() == 0 && errOut.buf.Len() == 0:
		return "", unixVersionRunFailed
	}
	return "", unixVersionRunAnswered
}
