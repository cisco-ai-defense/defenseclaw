// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/defenseclaw/defenseclaw/internal/hermespath"
)

// Hermes named profiles (Preview, GitHub #1472).
//
// Hermes runs a named profile from <root>/profiles/<id>, a home of its own
// with its own config.yaml hooks and shell-hooks-allowlist.json; nothing
// hook-related is inherited from the root. A multiplexed Hermes gateway
// registers each profile's own hooks in that profile's scope (2026.9.7 and
// later), and from 2026.9.14 on every hook payload names the profile it
// fired in ("profile", derived by Hermes from its home). DefenseClaw guards
// the profiles the configuration selects (SetupOpts.HermesProfiles) by
// registering the same hooks in each selected home, all or nothing; the
// gateway attributes each event from the payload. A profile Hermes can run
// that is not selected is refused, as the default-profile connector refused
// every named profile, because a multiplexed gateway would run it
// unguarded.

// hermesProfileFirstRelease and hermesProfileFirstDate are the first Hermes
// release that both registers a named profile's hooks in a multiplexed
// gateway and names the profile in the hook payload (v2026.9.14, 0.21.3).
const (
	hermesProfileFirstRelease = "v0.21.3"
	hermesProfileFirstDate    = "2026.9.14"
)

// hermesProfileScanMax bounds the entries of <root>/profiles DefenseClaw
// reads, as the default-profile check did.
const hermesProfileScanMax = 256

// hermesProfileMax is config.HermesMaxProfiles: the most named profiles a
// Hermes home may hold for DefenseClaw to guard it.
const hermesProfileMax = 64

// hermesHome is one Hermes home DefenseClaw registers its hooks in: the
// default profile (profile "") or a selected named profile.
type hermesHome struct {
	profile string
	config  string
}

func (h hermesHome) dir() string       { return filepath.Dir(h.config) }
func (h hermesHome) allowlist() string { return filepath.Join(h.dir(), HermesAllowlistFileName) }

// configLogical and allowlistLogical name the home's receipts. The default
// profile keeps the 1.0.11 names, so a default-only install needs no
// migration; a named profile's are prefixed and suffixed (an id never holds
// a path separator, so the names are distinct per profile).
func (h hermesHome) configLogical() string {
	if h.profile == "" {
		return hermesConfigLogicalName
	}
	return hermesProfileReceiptPrefix + h.profile + "-" + hermesConfigLogicalName
}

func (h hermesHome) allowlistLogical() string {
	if h.profile == "" {
		return hermesAllowlistLogicalName
	}
	return hermesProfileReceiptPrefix + h.profile + "-" + hermesAllowlistLogicalName
}

const hermesProfileReceiptPrefix = "profile-"

// hermesProfilesDir is <root>/profiles for the root config.yaml.
func hermesProfilesDir(rootConfig string) string {
	return filepath.Join(filepath.Dir(rootConfig), "profiles")
}

// hermesProfileHome is the home of named profile id under the root config.
func hermesProfileHome(rootConfig, id string) hermesHome {
	return hermesHome{profile: id, config: filepath.Join(hermesProfilesDir(rootConfig), id, "config.yaml")}
}

// hermesHomesFor lists the homes of rootConfig: the default first, then
// each profile in order.
func hermesHomesFor(rootConfig string, profiles []string) []hermesHome {
	homes := []hermesHome{{config: rootConfig}}
	for _, id := range profiles {
		homes = append(homes, hermesProfileHome(rootConfig, id))
	}
	return homes
}

// hermesGuardedProfiles is what Verify, the locations and teardown cover:
// the selection (opts.HermesProfiles) and what the last Setup recorded it
// applied. A caller that did not pass the selection checks the recorded
// homes; a selection Setup has not applied yet fails Verify until it does.
func hermesGuardedProfiles(opts SetupOpts) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{opts.HermesProfiles, readHermesSetUpRecord(opts.DataDir).Profiles} {
		for _, id := range list {
			if hermesConfiguredProfileID(id) && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}

// hermesConfiguredProfileID mirrors config.HermesProfileID: the canonical
// Hermes id, never "default".
func hermesConfiguredProfileID(id string) bool {
	return hermesProfileEntryName(id) && !strings.HasSuffix(id, "\n") && strings.ToLower(id) == id
}

// hermesProfileConfigPaths are the config.yaml files of the guarded named
// profiles, for the connector locations (watch, seal, verify).
func hermesProfileConfigPaths(opts SetupOpts) []string {
	profiles := hermesGuardedProfiles(opts)
	if len(profiles) == 0 {
		return nil
	}
	root := hermesConfigPath(opts)
	if root == "" || validateHermesWindowsConfigPath(root) != nil {
		return nil
	}
	var paths []string
	for _, home := range hermesHomesFor(root, profiles)[1:] {
		paths = append(paths, home.config)
	}
	return paths
}

var (
	hermesReleaseDateRE   = regexp.MustCompile(`(?:^|[^0-9.])([0-9]{4})\.([0-9]{1,2})\.([0-9]{1,2})(?:[^0-9]|$)`)
	hermesReleaseSemverRE = regexp.MustCompile(`(?i)(?:^|[^0-9a-z.])v?([0-9]+\.[0-9]+\.[0-9]+)(?:[^0-9]|$)`)
)

// hermesVersionSupportsProfiles reports whether the Hermes version string
// Setup probed is a release at or after the profile floor. The release date
// decides when the string carries one (a release, an exact date pin, a git
// build that prints its release date); otherwise a plain semantic version.
// A git build without a release date, "unknown" or anything else that does
// not parse is not.
func hermesVersionSupportsProfiles(version string) bool {
	version = strings.TrimSpace(version)
	if version == "" {
		return false
	}
	if m := hermesReleaseDateRE.FindStringSubmatch(version); m != nil {
		return compareHermesDate(m[1:], strings.Split(hermesProfileFirstDate, ".")) >= 0
	}
	if gitBuildVersionRE.MatchString(version) {
		return false
	}
	if m := hermesReleaseSemverRE.FindStringSubmatch(version); m != nil && semver.IsValid("v"+m[1]) {
		return semver.Compare("v"+m[1], hermesProfileFirstRelease) >= 0
	}
	return false
}

func compareHermesDate(a, b []string) int {
	for i := 0; i < 3; i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// validateHermesProfiles checks the Hermes home of rootConfig against the
// selected named profiles. With none selected it is the 1.0.11
// default-profile check: any named profile Hermes can run is refused. With
// a selection, every named profile must be selected, each selected profile
// must be a real directory under profiles/, and the install must be one the
// connector supports for named profiles (a per-user Linux or macOS install,
// HERMES_HOME the default root, a Hermes release at or after the floor when
// setup knows it). It reads only; every refusal changes nothing.
func validateHermesProfiles(opts SetupOpts, rootConfig string, selected []string, agentVersion string, setup bool) error {
	home := filepath.Clean(filepath.Dir(rootConfig))
	if strings.EqualFold(filepath.Base(filepath.Dir(home)), "profiles") {
		return fmt.Errorf("Hermes named profiles are unsupported by the single-HERMES_HOME connector; point HERMES_HOME at the default profile (run 'hermes profile use default') and retry (select named profiles with 'defenseclaw setup hermes --profile NAME'); no changes made") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	if len(selected) > 0 {
		goos := opts.GOOS
		if goos == "" {
			goos = runtime.GOOS
		}
		switch {
		case goos == "windows":
			return errors.New("Hermes named profiles are not supported on Windows yet; remove connectors.hermes.profiles (defenseclaw setup hermes --no-profiles) and retry; no changes made") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		case opts.ManagedEnterprise:
			return errors.New("Hermes named profiles are not supported on managed installs yet; no changes made") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		case HermesConfigPathOverride == "" && !sameManagedTarget(rootConfig, hermespath.ConfigPathForUserHome(userHomeDir())):
			return fmt.Errorf("Hermes named profiles are supported only in the default Hermes root (~/.hermes), and HERMES_HOME names %s; unset HERMES_HOME and retry; no changes made", home) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		case setup && !hermesVersionSupportsProfiles(agentVersion):
			version := strings.TrimSpace(agentVersion)
			if version == "" {
				version = "an unknown version"
			}
			return fmt.Errorf("Hermes named profiles need Hermes %s (%s) or later, and this Hermes is %s; update Hermes ('hermes update') or remove connectors.hermes.profiles (defenseclaw setup hermes --no-profiles) and retry; no changes made", strings.TrimPrefix(hermesProfileFirstRelease, "v"), hermesProfileFirstDate, version) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
	}
	isSelected := map[string]bool{}
	for _, id := range selected {
		isSelected[id] = true
	}
	activeProfile := filepath.Join(home, "active_profile")
	if info, err := os.Lstat(activeProfile); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("Hermes active_profile is not a regular non-symlink file") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		if info.Size() > 4096 {
			return fmt.Errorf("Hermes active_profile exceeds the bounded inspection limit") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		data, readErr := os.ReadFile(activeProfile)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("inspect Hermes active_profile: %w", readErr)
		}
		if profile := strings.TrimSpace(string(data)); profile != "" && !strings.EqualFold(profile, "default") && !isSelected[profile] {
			if len(selected) == 0 {
				return fmt.Errorf("Hermes active named profile %q is unsupported by the single-HERMES_HOME connector; switch back with 'hermes profile use default' and retry; no changes made", profile) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			}
			return fmt.Errorf("Hermes active named profile %q is not selected; select it with 'defenseclaw setup hermes --profile %s' or switch back with 'hermes profile use default' and retry; no changes made", profile, profile) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect Hermes active_profile: %w", err)
	}
	profilesDir := filepath.Join(home, "profiles")
	found := map[string]string{}
	if info, err := os.Lstat(profilesDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("Hermes profiles path is not a regular directory") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
		entries, err := readHermesProfileEntries(profilesDir)
		if err != nil {
			return err
		}
		profiles := 0
		for _, entry := range entries {
			if !hermesProfileEntryName(entry.Name()) {
				continue
			}
			if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
				continue
			}
			profiles++
			id := strings.TrimSuffix(strings.ToLower(entry.Name()), "\n")
			if len(selected) == 0 {
				return fmt.Errorf("Hermes named profile %q is unsupported by the single-HERMES_HOME connector; select it with 'defenseclaw setup hermes --profile %s' (Preview), remove it with 'hermes profile delete %s' (or move it out of %s) and retry; no changes made", entry.Name(), id, entry.Name(), profilesDir) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			}
			if !isSelected[id] {
				return fmt.Errorf("Hermes named profile %q is not selected, and a multiplexed Hermes gateway would run it unguarded; select it with 'defenseclaw setup hermes --profile %s', or remove it with 'hermes profile delete %s', and retry; no changes made", entry.Name(), id, entry.Name()) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			}
			if prior, dup := found[id]; dup || entry.Name() != id {
				if !dup {
					prior = entry.Name()
				}
				return fmt.Errorf("Hermes named profile %q is ambiguous: %q and %q name the same profile on this file system; rename one with 'hermes profile rename' and retry; no changes made", id, prior, entry.Name()) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("Hermes named profile %q is a symbolic link; DefenseClaw guards only a profile directory inside %s; no changes made", id, profilesDir) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			}
			found[id] = entry.Name()
		}
		if profiles > hermesProfileMax {
			return fmt.Errorf("Hermes home holds %d named profiles; DefenseClaw guards at most %d; no changes made", profiles, hermesProfileMax) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect Hermes profiles directory: %w", err)
	}
	for _, id := range selected {
		if _, ok := found[id]; ok {
			// A profile's own files are written in place: a link to another
			// home's file would bind two homes' receipts to one file.
			for _, file := range []string{"config.yaml", HermesAllowlistFileName} {
				path := filepath.Join(profilesDir, id, file)
				if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
					return fmt.Errorf("Hermes named profile %q: %s is not a regular file; DefenseClaw writes only a profile's own files; no changes made", id, path) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
				} else if err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("inspect Hermes named profile %q: %w", id, err) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
				}
			}
		}
		if _, ok := found[id]; !ok {
			return fmt.Errorf("Hermes named profile %q is selected but %s is not a profile directory; create it with 'hermes profile create %s', or remove it from connectors.hermes.profiles, and retry; no changes made", id, filepath.Join(profilesDir, id), id) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
		}
	}
	// gateway.multiplex_profiles is not checked: Hermes writes its default
	// (true) into config.yaml on its own, and a multiplexing gateway serves
	// the default profile plus the named profiles under profiles/, every one
	// of which is selected (and so set up) or refused above (GAP-1844).
	return nil
}

func readHermesProfileEntries(profilesDir string) ([]os.DirEntry, error) {
	directory, err := os.Open(profilesDir)
	if err != nil {
		return nil, fmt.Errorf("inspect Hermes profiles directory: %w", err)
	}
	entries, readErr := directory.ReadDir(hermesProfileScanMax + 1)
	closeErr := directory.Close()
	// ReadDir(n > 0) reports an empty directory as io.EOF.
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, fmt.Errorf("inspect Hermes profiles directory: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close Hermes profiles directory: %w", closeErr)
	}
	if len(entries) > hermesProfileScanMax {
		return nil, fmt.Errorf("Hermes profiles directory exceeds the bounded inspection limit") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	return entries, nil
}

// hermesProfileDirPresent reports whether a named profile's home is a real
// directory now. DefenseClaw writes a profile's files only then, so it never
// creates a profile Hermes would list (a deleted profile stays deleted).
func hermesProfileDirPresent(home hermesHome) bool {
	return home.profile == "" || realDirectory(home.dir())
}

// realDirectory reports whether dir is a directory and not a symbolic link.
func realDirectory(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// setupHermesHomes registers the hooks in every home, the default first,
// all or nothing: a failure in one home rolls back every home this run
// wrote, last first.
func setupHermesHomes(opts SetupOpts, rootConfig, hookScript string, profiles []string) (err error) {
	var written [][]*hermesFileSnapshot
	defer func() {
		if err == nil {
			return
		}
		var rollbackErrs []string
		for i := len(written) - 1; i >= 0; i-- {
			if rollbackErr := rollbackHermesFiles(written[i]); rollbackErr != nil {
				rollbackErrs = append(rollbackErrs, rollbackErr.Error())
			}
		}
		if len(rollbackErrs) > 0 {
			err = fmt.Errorf("%w; Hermes setup rollback: %s", err, strings.Join(rollbackErrs, "; "))
		}
	}()
	for _, home := range hermesHomesFor(rootConfig, profiles) {
		snapshots, setupErr := setupHermesFilesFor(opts, home, hookScript)
		if setupErr != nil {
			if home.profile != "" {
				return fmt.Errorf("Hermes profile %s: %w", home.profile, setupErr) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			}
			return setupErr
		}
		written = append(written, snapshots)
	}
	// The default profile's file as it is now is the last known good copy,
	// recorded once every home is set up (a rollback cannot take it back).
	// Best effort: the guardian's next verify that passes keeps it too.
	recordAgentConfigCopy("hermes", opts.DataDir, rootConfig)
	return nil
}

// hermesProfileReceipts lists the named profiles that hold a receipt in the
// data directory (connector_backups/hermes/profile-<id>-config.yaml.json or
// its allowlist twin).
func hermesProfileReceipts(dataDir string) []string {
	entries, err := os.ReadDir(filepath.Join(dataDir, "connector_backups", "hermes"))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, hermesProfileReceiptPrefix) {
			continue
		}
		rest := strings.TrimPrefix(name, hermesProfileReceiptPrefix)
		for _, logical := range []string{hermesConfigLogicalName, hermesAllowlistLogicalName} {
			suffix := "-" + strings.NewReplacer("/", "_", "\\", "_", ":", "_", " ", "_").Replace(logical) + ".json"
			if id, ok := strings.CutSuffix(rest, suffix); ok && hermesConfiguredProfileID(id) && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}

// hermesProfileReceiptTarget is the config.yaml a profile's config receipt
// is bound to, or "" when it has none.
func hermesProfileReceiptTarget(dataDir, id string) string {
	home := hermesHome{profile: id}
	backup, err := loadManagedFileBackupPath(managedFileBackupPath(dataDir, "hermes", home.configLogical()))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(backup.Path)
}

// hermesProfileHomesToRelease lists the named-profile homes besides keep
// that can hold this data directory's hooks: every profile recorded or
// holding a receipt (at the target its receipt is bound to), and every
// profile directory under profiles/ whose files hold DefenseClaw's entries
// (a renamed or deselected profile). keep are homes Setup is about to
// register; nil keeps none (teardown).
func (c *hookOnlyConnector) hermesProfileHomesToRelease(opts SetupOpts, rootConfig string, keep []hermesHome) []hermesHome {
	kept := func(config string) bool {
		for _, home := range keep {
			if sameManagedTarget(home.config, config) {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	var out []hermesHome
	add := func(home hermesHome) {
		key := home.profile + "\x00" + filepath.Clean(home.config)
		if home.config == "" || seen[key] || kept(home.config) {
			return
		}
		seen[key] = true
		out = append(out, home)
	}
	ids := append(append([]string{}, readHermesSetUpRecord(opts.DataDir).Profiles...), hermesProfileReceipts(opts.DataDir)...)
	for _, id := range ids {
		if !hermesConfiguredProfileID(id) {
			continue
		}
		if target := hermesProfileReceiptTarget(opts.DataDir, id); target != "" {
			add(hermesHome{profile: id, config: target})
		}
		add(hermesProfileHome(rootConfig, id))
	}
	profilesDir := hermesProfilesDir(rootConfig)
	if info, err := os.Lstat(profilesDir); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		if entries, err := readHermesProfileEntries(profilesDir); err == nil {
			hookScript := c.hookCommand(opts)
			command := hermesConfiguredHookCommand(hookScript, opts.HookExecutable)
			for _, entry := range entries {
				id := entry.Name()
				if !hermesConfiguredProfileID(id) || !entry.IsDir() {
					continue
				}
				home := hermesProfileHome(rootConfig, id)
				if hooks, approvals, err := hermesHomeHoldsOwnedEntries(home.config, hookScript, command); err == nil && (hooks || approvals) {
					add(home)
				}
			}
		}
	}
	return out
}

// releaseHermesProfileHomes releases each home: a home whose profile
// directory is gone only loses its receipts (DefenseClaw never recreates a
// profile).
func (c *hookOnlyConnector) releaseHermesProfileHomes(opts SetupOpts, homes []hermesHome) []string {
	var errs []string
	for _, home := range homes {
		if !hermesProfileDirPresent(home) {
			discardManagedFileBackup(opts.DataDir, c.name, home.configLogical())
			discardManagedFileBackup(opts.DataDir, c.name, home.allowlistLogical())
			continue
		}
		// A profile file swapped for a link after Setup is left alone: the
		// writes follow links and would change another file.
		if linked := hermesProfileLinkedFile(home); linked != "" {
			errs = append(errs, fmt.Sprintf("Hermes profile %s: %s is not a regular file; DefenseClaw's entries there were left in place", home.profile, linked))
			continue
		}
		for _, failure := range c.releaseHermesHomeAs(opts, home) {
			errs = append(errs, fmt.Sprintf("Hermes profile %s (%s): %s", home.profile, home.config, failure))
		}
	}
	return errs
}

// recordHermesProfiles sets the profiles of the setup record.
func recordHermesProfiles(dataDir string, profiles []string) error {
	record := readHermesSetUpRecord(dataDir)
	record.Profiles = append([]string(nil), profiles...)
	if len(record.Profiles) == 0 {
		record.Profiles = nil
	}
	return writeHermesSetUpRecord(dataDir, record)
}

// unionHermesProfiles is the sorted union of two profile lists.
func unionHermesProfiles(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range append(append([]string{}, a...), b...) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// verifyHermesProfileHomesClean fails while a named-profile home still holds
// this data directory's hooks or approvals after teardown.
func (c *hookOnlyConnector) verifyHermesProfileHomesClean(opts SetupOpts, rootConfig string) error {
	hookScript := c.hookCommand(opts)
	command := hermesConfiguredHookCommand(hookScript, opts.HookExecutable)
	for _, home := range c.hermesProfileHomesToRelease(opts, rootConfig, nil) {
		if !hermesProfileDirPresent(home) {
			continue
		}
		hooks, approvals, err := hermesHomeHoldsOwnedEntries(home.config, hookScript, command)
		if err != nil {
			return fmt.Errorf("hermes teardown not verified: Hermes profile %s: %w", home.profile, err)
		}
		if hooks || approvals {
			return fmt.Errorf("hermes teardown incomplete: DefenseClaw hook entries remain in Hermes profile %s (%s)", home.profile, home.config)
		}
	}
	return nil
}

// orphanedHermesProfileHomes are the named-profile homes that hold this data
// directory's hooks or approvals but are not guarded (not selected and not
// recorded): a deselected or renamed profile.
func (c *hookOnlyConnector) orphanedHermesProfileHomes(opts SetupOpts, rootConfig string) []string {
	guarded := hermesHomesFor(rootConfig, hermesGuardedProfiles(opts))
	hookScript := c.hookCommand(opts)
	command := hermesConfiguredHookCommand(hookScript, opts.HookExecutable)
	var found []string
	for _, home := range c.hermesProfileHomesToRelease(opts, rootConfig, guarded) {
		if !hermesProfileDirPresent(home) {
			continue
		}
		if hooks, approvals, err := hermesHomeHoldsOwnedEntries(home.config, hookScript, command); err == nil && (hooks || approvals) {
			found = append(found, home.config)
		}
	}
	return found
}

// hermesNamedProfileConfig reports whether path is the config.yaml of a
// named profile (<root>/profiles/<id>/config.yaml). The default home is
// never inside profiles/ (validateHermesProfiles refuses that).
func hermesNamedProfileConfig(path string) bool {
	return strings.EqualFold(filepath.Base(filepath.Dir(filepath.Dir(filepath.Clean(path)))), "profiles")
}

// hermesProfileLinkedFile is the named profile's config.yaml or allowlist
// when it exists and is not a regular file (a symbolic link), else "".
func hermesProfileLinkedFile(home hermesHome) string {
	if home.profile == "" {
		return ""
	}
	for _, path := range []string{home.config, home.allowlist()} {
		if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
			return path
		}
	}
	return ""
}
