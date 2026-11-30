// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

// watcherCreatedDirsFile, in the DefenseClaw data directory, lists the
// folders DefenseClaw created because they were missing: those the gateway's
// install watcher started watching, and the parents of the agent config files
// a connector setup wrote. Uninstall removes the ones still empty
// (cli/defenseclaw/commands/cmd_uninstall.py _remove_created_dirs).
const (
	watcherCreatedDirsFile     = "watcher-created-dirs.json"
	watcherCreatedDirsMaxBytes = 1 << 20
)

type watcherCreatedDirs struct {
	Dirs []string `json:"dirs"`
}

// RecordWatcherCreatedDirs adds dirs, absolute paths the install watcher just
// created, to the data directory's list, so a teardown can remove them again
// while they are still empty.
func RecordWatcherCreatedDirs(dataDir string, dirs []string) error {
	if strings.TrimSpace(dataDir) == "" || len(dirs) == 0 {
		return nil
	}
	return recordCreatedDirs(filepath.Join(dataDir, watcherCreatedDirsFile), dirs)
}

// SetupRecordingCreatedDirs runs conn.Setup and adds to the data directory's
// list the folders below the home directory that it created for the agent
// config files the connector owns (~/.copilot/hooks, say), so uninstall can
// remove them again while they are empty. The list is best effort: Setup's
// own result is what it returns.
func SetupRecordingCreatedDirs(ctx context.Context, conn Connector, opts SetupOpts) error {
	missing := missingConfigDirs(conn, opts)
	err := conn.Setup(ctx, opts)
	recordDirsNowPresent(opts.DataDir, missing)
	return err
}

// recordDirsNowPresent adds to the data directory's list each of missing,
// folders that did not exist before a DefenseClaw write, that is a folder
// now. Best effort.
func recordDirsNowPresent(dataDir string, missing []string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	var created []string
	for _, dir := range missing {
		if info, statErr := os.Lstat(dir); statErr == nil && info.Mode().Type() == fs.ModeDir {
			created = append(created, dir)
		}
	}
	// Refresh the record even when this setup created no folders: an older
	// workspace can have been removed since another connector last wrote it.
	_ = recordCreatedDirs(filepath.Join(dataDir, watcherCreatedDirsFile), created)
}

// prepareOpenCodePluginArtifactDestination creates the plugin folder of
// path (~/.config/opencode/plugins) and records the folders below the home
// it had to create, so uninstall removes them again once they are empty:
// the folder is made before any connector Setup runs (the gateway's
// registration snapshot), so SetupRecordingCreatedDirs never sees it
// missing, and the plugin file is not one of the hook config paths.
//
// A plugin folder that already holds nothing but DefenseClaw's plugin (or
// nothing at all) is recorded too: an earlier release made it for its plugin
// without listing it, so it stayed after uninstall (GAP-1106).
func prepareOpenCodePluginArtifactDestination(path, dataDir string) error {
	var missing []string
	if home := strings.TrimSpace(userHomeDir()); home != "" && filepath.IsAbs(path) {
		missing = missingParentDirs(filepath.Clean(home), path)
		if dir := filepath.Dir(filepath.Clean(path)); len(missing) == 0 &&
			belowDir(filepath.Clean(home), dir) && openCodePluginDirHoldsOnlyDefenseClaw(path) {
			missing = []string{dir}
		}
	}
	err := createOpenCodePluginArtifactDestination(path)
	recordDirsNowPresent(dataDir, missing)
	return err
}

// openCodePluginDirHoldsOnlyDefenseClaw reports whether the folder of path,
// the OpenCode plugin, is a real folder whose only entries are that plugin
// and its Windows lock file.
func openCodePluginDirHoldsOnlyDefenseClaw(path string) bool {
	dir := filepath.Dir(filepath.Clean(path))
	if info, err := os.Lstat(dir); err != nil || info.Mode().Type() != fs.ModeDir {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	name := filepath.Base(path)
	for _, entry := range entries {
		if entry.Name() != name && entry.Name() != name+".lock" {
			return false
		}
	}
	return true
}

// RemovalLeavingNoNewDirs runs fn, a removal of conn's registration for a
// target. The agent config folders below the home that fn itself created
// and left empty go again (removing Codex's hooks made an empty ~/.codex in
// an account where Codex never ran, and the purge then left it). When the
// data directory did not exist, the known managed hook scripts and locks
// fn put there go too. An account file created during fn stays.
func RemovalLeavingNoNewDirs(conn Connector, opts SetupOpts, fn func() error) error {
	dataDir := filepath.Clean(strings.TrimSpace(opts.DataDir))
	_, statErr := os.Lstat(dataDir)
	dataDirMissing := strings.TrimSpace(opts.DataDir) != "" && errors.Is(statErr, fs.ErrNotExist)
	missing := missingConfigDirs(conn, opts)
	err := fn()
	if dataDirMissing {
		if info, statErr := os.Lstat(dataDir); statErr == nil && info.IsDir() {
			var managed []string
			if owner, ok := conn.(HookScriptOwner); ok {
				for _, name := range owner.HookScriptNames(opts) {
					if name != "" && name != "." && filepath.Base(name) == name {
						managed = append(managed, filepath.ToSlash(filepath.Join("hooks", name)))
					}
				}
			}
			_, removeErr := purgeUserStateWithManagedFiles(dataDir, managed)
			if removeErr != nil && err == nil {
				err = removeErr
			}
		}
	}
	sort.Slice(missing, func(i, j int) bool { return len(missing[i]) > len(missing[j]) })
	for _, dir := range missing {
		_ = os.Remove(dir) // only empty folders go
	}
	return err
}

// missingConfigDirs returns the missing folders between the home directory
// and each agent file conn writes, deepest first: its hook config files and
// the agent files its Setup patches (AgentPaths: OpenCode's plugin and
// opencode.json, say, which make ~/.config/opencode in a home where OpenCode
// never ran). Files in the data directory are DefenseClaw's own and go with it.
func missingConfigDirs(conn Connector, opts SetupOpts) []string {
	home := strings.TrimSpace(userHomeDir())
	if home == "" || conn == nil {
		return nil
	}
	home = filepath.Clean(home)
	paths := HookConfigPathsForConnector(conn, opts)
	if provider, ok := conn.(AgentPathProvider); ok {
		paths = append(paths, provider.AgentPaths(opts).PatchedFiles...)
	}
	dataDir := filepath.Clean(strings.TrimSpace(opts.DataDir))
	var missing []string
	for _, path := range uniqueNonEmptyStrings(paths) {
		if !filepath.IsAbs(path) {
			continue
		}
		if strings.TrimSpace(opts.DataDir) != "" && (filepath.Clean(path) == dataDir || belowDir(dataDir, path)) {
			continue
		}
		for _, dir := range missingParentDirs(home, path) {
			if !slices.Contains(missing, dir) {
				missing = append(missing, dir)
			}
		}
	}
	return missing
}

// missingParentDirs returns the missing folders between home and path,
// deepest first.
func missingParentDirs(home, path string) []string {
	var missing []string
	for dir := filepath.Dir(filepath.Clean(path)); belowDir(home, dir); dir = filepath.Dir(dir) {
		if _, statErr := os.Lstat(dir); !errors.Is(statErr, fs.ErrNotExist) {
			break
		}
		missing = append(missing, dir)
	}
	return missing
}

// belowDir reports whether path is strictly inside root.
func belowDir(root, path string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != "." && relative != ".." &&
		!strings.HasPrefix(relative, ".."+string(filepath.Separator)) && !filepath.IsAbs(relative)
}

// recordCreatedDirs adds dirs to the created-folder list at path.
func recordCreatedDirs(path string, dirs []string) error {
	record := readWatcherCreatedDirs(path)
	if len(record.Dirs) == 0 && len(dirs) == 0 {
		return nil
	}
	known := make(map[string]struct{}, len(record.Dirs)+len(dirs))
	kept := record.Dirs[:0]
	changed := false
	for _, dir := range record.Dirs {
		// A removed or replaced folder is no longer one DefenseClaw can
		// later clean up. Keep entries whose state cannot be read so a
		// transient error does not lose the cleanup record.
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) || (err == nil && info.Mode().Type() != fs.ModeDir) {
			changed = true
			continue
		}
		kept = append(kept, dir)
		known[dir] = struct{}{}
	}
	record.Dirs = kept
	for _, dir := range dirs {
		dir = filepath.Clean(dir)
		if _, seen := known[dir]; seen || !filepath.IsAbs(dir) {
			continue
		}
		known[dir] = struct{}{}
		record.Dirs = append(record.Dirs, dir)
		changed = true
	}
	if !changed {
		return nil
	}
	if len(record.Dirs) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeWatcherCreatedDirs(path, record.Dirs)
}

// RemoveOpenCodeWatcherCreatedDirs removes the folders the install watcher
// created below the OpenCode config folder that are still empty. Only the
// explicit `connector teardown` calls it, which uninstall runs after stopping
// the gateway. A teardown inside a running gateway (guardrail disabled, or a
// failed setup's rollback) leaves them: that gateway's watcher still watches
// them and would miss what is installed there next.
func RemoveOpenCodeWatcherCreatedDirs(dataDir string) {
	removeWatcherCreatedDirs(dataDir, filepath.Dir(filepath.Dir(opencodePluginPath(SetupOpts{}))))
}

// removeWatcherCreatedDirs removes, deepest first, each listed folder below
// root that is still an empty folder reached through real folders from root.
// Anything else stays on disk: a folder that now has content, one replaced by
// a link or a file, and every folder outside root. It is best effort, and the
// list keeps only the folders outside root and those left with content.
func removeWatcherCreatedDirs(dataDir, root string) {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(root) == "" {
		return
	}
	removeCreatedDirs(filepath.Join(dataDir, watcherCreatedDirsFile), root)
}

// removeCreatedDirs is removeWatcherCreatedDirs for the list at path.
func removeCreatedDirs(path, root string) {
	record := readWatcherCreatedDirs(path)
	if len(record.Dirs) == 0 {
		return
	}
	root = filepath.Clean(root)
	dirs := append([]string(nil), record.Dirs...)
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	var kept []string
	for _, dir := range dirs {
		relative, err := filepath.Rel(root, dir)
		if err != nil || relative == "." || relative == ".." ||
			strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			kept = append(kept, dir)
			continue
		}
		if !realDirectoryChain(root, dir) {
			continue
		}
		if err := os.Remove(dir); err != nil {
			kept = append(kept, dir)
		}
	}
	if len(kept) == 0 {
		_ = os.Remove(path)
		return
	}
	_ = writeWatcherCreatedDirs(path, kept)
}

// realDirectoryChain reports whether dir and every folder between it and
// root is a plain directory, not a link, junction or file.
func realDirectoryChain(root, dir string) bool {
	for current := dir; current != root; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || info.Mode().Type() != fs.ModeDir {
			return false
		}
		if filepath.Dir(current) == current {
			return false
		}
	}
	return true
}

func readWatcherCreatedDirs(path string) watcherCreatedDirs {
	var record watcherCreatedDirs
	data, err := safefile.ReadRegularFileBounded(path, watcherCreatedDirsMaxBytes)
	if err != nil || json.Unmarshal(data, &record) != nil {
		return watcherCreatedDirs{}
	}
	return record
}

func writeWatcherCreatedDirs(path string, dirs []string) error {
	sort.Strings(dirs)
	data, err := json.Marshal(watcherCreatedDirs{Dirs: dirs})
	if err != nil {
		return err
	}
	return safefile.Write(path, append(data, '\n'))
}

// RemoveWatcherCreatedDirsFor removes, once a connector is removed, the
// folders the install watcher created for it that are still empty: each
// recorded folder below the home that is one of dirs (the connector's skill
// and plugin folders) or holds one, deepest first. A folder that is, or
// holds, one of keep (the folders a remaining connector still watches), one
// with anything in it and one reached through a link stay (GAP-2354).
func RemoveWatcherCreatedDirsFor(dataDir string, dirs, keep []string) {
	home := strings.TrimSpace(userHomeDir())
	dataDir = strings.TrimSpace(dataDir)
	if home == "" || dataDir == "" || !filepath.IsAbs(home) || len(dirs) == 0 {
		return
	}
	home, dataDir = filepath.Clean(home), filepath.Clean(dataDir)
	recordPath := filepath.Join(dataDir, watcherCreatedDirsFile)
	record := readWatcherCreatedDirs(recordPath)
	// Windows paths differ in case only: compare them folded, so a folder a
	// remaining connector watches is never taken for another one.
	fold := func(path string) string {
		if runtime.GOOS == "windows" {
			return strings.ToLower(path)
		}
		return path
	}
	holds := func(dir string, paths []string) bool {
		dir = fold(dir)
		for _, path := range paths {
			path = fold(filepath.Clean(path))
			if filepath.IsAbs(path) && (path == dir || belowDir(dir, path)) {
				return true
			}
		}
		return false
	}
	var candidates []string
	for _, dir := range record.Dirs {
		dir = filepath.Clean(dir)
		if !belowDir(home, dir) || dir == dataDir || belowDir(dataDir, dir) {
			continue
		}
		if holds(dir, dirs) && !holds(dir, keep) {
			candidates = append(candidates, dir)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return len(candidates[i]) > len(candidates[j]) })
	removed := map[string]bool{}
	for _, dir := range candidates {
		if !realDirectoryChain(home, dir) {
			continue
		}
		if err := os.Remove(dir); err == nil { // only empty folders go
			removed[dir] = true
		}
	}
	if len(removed) == 0 {
		return
	}
	var kept []string
	for _, dir := range record.Dirs {
		if !removed[filepath.Clean(dir)] {
			kept = append(kept, dir)
		}
	}
	if len(kept) == 0 {
		_ = os.Remove(recordPath)
		return
	}
	_ = writeWatcherCreatedDirs(recordPath, kept)
}

// RemoveCreatedDirsOf removes, once conn's registration is gone, the folders
// below the home that DefenseClaw recorded as created for conn's agent
// files (watcher-created-dirs.json: ~/.config/amp/plugins for Amp, say) and
// that are still empty, deepest first, and conn's connector_backups folder
// when it is empty. An administrator who removes a connector then gets each
// enrolled home back as it was before the connector was added (rel-1-0-6
// GAP-0207). A folder with anything in it, one reached through a link, and
// every other recorded folder stay; only removed folders leave the list.
func RemoveCreatedDirsOf(conn Connector, opts SetupOpts) {
	home := strings.TrimSpace(userHomeDir())
	dataDir := strings.TrimSpace(opts.DataDir)
	if conn == nil || home == "" || dataDir == "" || !filepath.IsAbs(home) {
		return
	}
	home, dataDir = filepath.Clean(home), filepath.Clean(dataDir)
	paths := HookConfigPathsForConnector(conn, opts)
	if provider, ok := conn.(AgentPathProvider); ok {
		paths = append(paths, provider.AgentPaths(opts).PatchedFiles...)
	}
	paths = append(paths, ManagedPluginArtifacts(conn, opts)...)
	recordPath := filepath.Join(dataDir, watcherCreatedDirsFile)
	record := readWatcherCreatedDirs(recordPath)
	var candidates []string
	for _, dir := range record.Dirs {
		dir = filepath.Clean(dir)
		if !belowDir(home, dir) || (dir == dataDir || belowDir(dataDir, dir)) {
			continue
		}
		for _, path := range paths {
			if filepath.IsAbs(path) && belowDir(dir, filepath.Clean(path)) {
				candidates = append(candidates, dir)
				break
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return len(candidates[i]) > len(candidates[j]) })
	removed := map[string]bool{}
	for _, dir := range candidates {
		if !realDirectoryChain(home, dir) {
			continue
		}
		if err := os.Remove(dir); err == nil {
			removed[dir] = true
		}
	}
	if len(removed) > 0 {
		var kept []string
		for _, dir := range record.Dirs {
			if !removed[filepath.Clean(dir)] {
				kept = append(kept, dir)
			}
		}
		if len(kept) == 0 {
			_ = os.Remove(recordPath)
		} else {
			_ = writeWatcherCreatedDirs(recordPath, kept)
		}
	}
	if name := strings.TrimSpace(conn.Name()); name != "" && !strings.ContainsAny(name, `/\`) {
		backups := filepath.Join(dataDir, "connector_backups", name)
		if info, err := os.Lstat(backups); err == nil && info.Mode().Type() == fs.ModeDir {
			_ = os.Remove(backups) // only when empty
		}
	}
}
