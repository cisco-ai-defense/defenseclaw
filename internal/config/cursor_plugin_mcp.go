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

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
)

// cursorPluginDirEntriesMax bounds each level of the plugin cache walk.
const cursorPluginDirEntriesMax = 256

// cursorPluginCacheComplete is the file Cursor writes into a cached plugin
// version once its archive is fully extracted.
const cursorPluginCacheComplete = ".cache-complete"

// ReadCursorPluginMCPServersUnderHome lists the MCP servers bundled by the
// Cursor plugins cached under home, at
// .cursor/plugins/cache/<marketplace>/<plugin>/<version>. Cursor loads a
// version only once it holds .cache-complete; of the versions it has not
// yet pruned, the one completed last is read.
// A server keeps its mcp.json key as its name: Cursor names the server
// plugin-<plugin>-<key> in its own MCP list but reports the bare key as a
// hook's mcp_server_name, which is the name observed tools are joined by.
// The plugins of .cursor/plugins/local follow (cursorLocalPluginMCPServers);
// a marketplace server wins a name both use.
// Servers read before an unreadable, invalid or unsafe source are returned
// with its error.
func ReadCursorPluginMCPServersUnderHome(home string) ([]MCPServerEntry, error) {
	return ReadCursorPluginMCPServersUnderHomeWith(home, PluginFileAccess{})
}

// ReadCursorPluginMCPServersUnderHomeWith is
// ReadCursorPluginMCPServersUnderHome resolving links and reading files
// through files.
func ReadCursorPluginMCPServersUnderHomeWith(home string, files PluginFileAccess) ([]MCPServerEntry, error) {
	home = strings.TrimSpace(home)
	if !filepath.IsAbs(home) {
		return nil, nil
	}
	plugins := filepath.Join(filepath.Clean(home), ".cursor", "plugins")
	out, cacheErr := cursorCachedPluginMCPServers(filepath.Join(plugins, "cache"), files)
	local, localErr := cursorLocalPluginMCPServers(filepath.Join(plugins, "local"), files)
	return dedupMCPEntries(append(out, local...)), errors.Join(cacheErr, localErr)
}

func cursorCachedPluginMCPServers(cache string, files PluginFileAccess) ([]MCPServerEntry, error) {
	marketplaces, err := readCursorPluginDir(cache)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var errs []error
	if err != nil {
		errs = append(errs, err)
	}
	var out []MCPServerEntry
	for _, marketplace := range marketplaces {
		marketplaceDir := filepath.Join(cache, marketplace)
		plugins, err := readCursorPluginDir(marketplaceDir)
		if err != nil {
			errs = append(errs, err)
		}
		for _, plugin := range plugins {
			pluginDir := filepath.Join(marketplaceDir, plugin)
			version, err := cursorPluginActiveVersion(pluginDir)
			if err != nil {
				errs = append(errs, err)
			}
			if version == "" {
				continue
			}
			entries, err := cursorPluginRootMCPServers(filepath.Join(pluginDir, version), files)
			if err != nil {
				errs = append(errs, err)
			}
			out = append(out, entries...)
		}
	}
	return dedupMCPEntries(out), errors.Join(errs...)
}

// cursorLocalPluginMCPServers lists the MCP servers of the plugins in local
// (.cursor/plugins/local/<plugin>), which Cursor loads in place when local
// plugin imports are allowed. A folder is a plugin when it holds
// .cursor-plugin/plugin.json or a root plugin.json. A link is followed only
// when it resolves to a folder inside local; Cursor skips any other, so it is
// left out, reported only when files.ReportSkippedLinks is set.
func cursorLocalPluginMCPServers(local string, files PluginFileAccess) ([]MCPServerEntry, error) {
	info, err := os.Lstat(local)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("Cursor local plugin folder %s is not a directory", local) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	f, err := os.Open(local) // #nosec G304 -- the user's Cursor local plugin folder
	if err != nil {
		return nil, err
	}
	children, err := f.ReadDir(cursorPluginDirEntriesMax + 1)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var errs []error
	if len(children) > cursorPluginDirEntriesMax {
		children = children[:cursorPluginDirEntriesMax]
		errs = append(errs, fmt.Errorf("Cursor local plugin folder %s has more than %d entries", local, cursorPluginDirEntriesMax)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
	var realLocal string
	var out []MCPServerEntry
	for _, child := range children {
		name := child.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		root := filepath.Join(local, name)
		probe := root
		if !child.IsDir() {
			if child.Type()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
				continue
			}
			if realLocal == "" {
				if realLocal, err = files.evalLinks(local); err != nil {
					errs = append(errs, err)
					break
				}
			}
			// Cursor itself skips a link that dangles (also through a file),
			// leads out of local or to a file; one that cannot be followed
			// for another reason (a folder on the way it may not search) is a
			// plugin left unread.
			target, err := files.evalLinks(root)
			skipped := cursorPathAbsent(err)
			if err == nil && !pluginPathBelow(runtime.GOOS, realLocal, target) {
				err, skipped = fmt.Errorf("it resolves outside %s", local), true
			}
			if err == nil {
				if info, statErr := os.Stat(target); statErr != nil {
					err, skipped = statErr, cursorPathAbsent(statErr)
				} else if !info.IsDir() {
					err, skipped = errors.New("it does not resolve to a folder"), true
				}
			}
			if err != nil {
				if !skipped || files.ReportSkippedLinks {
					errs = append(errs, fmt.Errorf("Cursor local plugin link %s is left out: %w", root, err)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
				}
				continue
			}
			probe = target
		}
		hasManifest, err := cursorLocalPluginHasManifest(probe)
		if err != nil {
			errs = append(errs, err)
		}
		if !hasManifest {
			continue
		}
		entries, err := cursorPluginRootMCPServers(root, files)
		if err != nil {
			errs = append(errs, err)
		}
		out = append(out, entries...)
	}
	return dedupMCPEntries(out), errors.Join(errs...)
}

// cursorLocalPluginHasManifest reports whether root holds a plugin manifest.
// A manifest that is absent is no manifest; one that cannot be checked is
// returned as an error, so the caller reports the plugin as unread rather
// than as no plugin.
func cursorLocalPluginHasManifest(root string) (bool, error) {
	var errs []error
	for _, rel := range []string{filepath.Join(".cursor-plugin", "plugin.json"), "plugin.json"} {
		path := filepath.Join(root, rel)
		info, err := os.Lstat(path)
		switch {
		case err == nil:
			if info.Mode().IsRegular() {
				return true, nil
			}
		case cursorPathAbsent(err):
		default:
			errs = append(errs, fmt.Errorf("Cursor local plugin manifest %s cannot be checked: %w", path, err)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
		}
	}
	return false, errors.Join(errs...)
}

// cursorPathAbsent reports an error for a path that is not there: missing,
// or reached through a file (ENOTDIR; Windows reports that as not found).
func cursorPathAbsent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// readCursorPluginDir lists the sorted child folders of dir. A linked child
// is left out and reported: Cursor extracts plugins into real folders, and
// a link could lead the walk out of the cache.
func readCursorPluginDir(dir string) ([]string, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("Cursor plugin folder %s is not a directory", dir) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	f, err := os.Open(dir) // #nosec G304 -- folder under the user's Cursor plugin cache
	if err != nil {
		return nil, err
	}
	defer f.Close()
	children, err := f.ReadDir(cursorPluginDirEntriesMax + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var errs []error
	if len(children) > cursorPluginDirEntriesMax {
		children = children[:cursorPluginDirEntriesMax]
		errs = append(errs, fmt.Errorf("Cursor plugin folder %s has more than %d entries", dir, cursorPluginDirEntriesMax)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	names := make([]string, 0, len(children))
	for _, child := range children {
		name := child.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		switch {
		case child.Type()&fs.ModeSymlink != 0:
			errs = append(errs, fmt.Errorf("Cursor plugin folder %s is a link", filepath.Join(dir, name))) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
		case child.IsDir():
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, errors.Join(errs...)
}

// cursorPluginActiveVersion is the cached version of the plugin at dir that
// Cursor finished extracting most recently, or "" when there is none. A
// version whose completion marker cannot be checked for another reason than
// its absence is reported.
func cursorPluginActiveVersion(dir string) (string, error) {
	versions, err := readCursorPluginDir(dir)
	errs := []error{err}
	active, activeAt := "", int64(0)
	for _, version := range versions {
		marker, statErr := os.Lstat(filepath.Join(dir, version, cursorPluginCacheComplete))
		if statErr != nil {
			if !errors.Is(statErr, fs.ErrNotExist) {
				errs = append(errs, statErr)
			}
			continue
		}
		if !marker.Mode().IsRegular() {
			continue
		}
		if at := marker.ModTime().UnixNano(); active == "" || at > activeAt || at == activeAt && version > active {
			active, activeAt = version, at
		}
	}
	return active, errors.Join(errs...)
}

// cursorPluginRootMCPServers reads the MCP servers of the plugin at root:
// the mcpServers of its manifest (.cursor-plugin/plugin.json for a Cursor
// plugin, plugin.json for an Agent Plugin), inline, as a file, or an array of
// either. As in Cursor's plugins reference, a manifest that declares
// mcpServers replaces the default discovery; without one, the plugin's
// .mcp.json, or else mcp.json, is read. A file the manifest names that is
// missing, an absolute path, or a value of another type is reported. As
// Cursor does, ${CURSOR_PLUGIN_ROOT} and ${CLAUDE_PLUGIN_ROOT} are expanded
// in command, args, env values and cwd.
func cursorPluginRootMCPServers(root string, files PluginFileAccess) ([]MCPServerEntry, error) {
	var errs []error
	var entries []MCPServerEntry
	expand := strings.NewReplacer("${CURSOR_PLUGIN_ROOT}", root, "${CLAUDE_PLUGIN_ROOT}", root).Replace
	add := func(found []MCPServerEntry, source string, err error) {
		for _, entry := range found {
			entry.Command, entry.URL, entry.CWD = expand(entry.Command), expand(entry.URL), expand(entry.CWD)
			for j := range entry.Args {
				entry.Args[j] = expand(entry.Args[j])
			}
			for key, value := range entry.Env {
				entry.Env[key] = expand(value)
			}
			entry.Source, entry.SourceScope = source, "plugin"
			entries = append(entries, entry)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	readFile := func(rel string, optional bool) bool {
		path, err := pluginRootFile(files, root, rel, "Cursor")
		var found []MCPServerEntry
		if err == nil {
			found, err = files.readDotMCPJSON(root, path)
		}
		if errors.Is(err, fs.ErrNotExist) {
			if optional {
				return false
			}
			err = missingPluginFile("Cursor", root, filepath.ToSlash(rel), err)
		}
		add(found, path, err)
		return true
	}
	declaresServers := false
	for _, rel := range []string{filepath.Join(".cursor-plugin", "plugin.json"), "plugin.json"} {
		path, err := pluginRootFile(files, root, rel, "Cursor")
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var data []byte
		if err == nil {
			data, err = files.readFile(root, path, maxMCPConfigFileBytes)
		}
		var manifest map[string]any
		if err == nil {
			err = json.Unmarshal(data, &manifest)
		}
		if err != nil {
			errs = append(errs, err)
			break
		}
		declared, present := manifest["mcpServers"]
		if !present {
			break
		}
		declaresServers = true
		shapes := []any{declared}
		if list, ok := declared.([]any); ok {
			shapes = list
		}
		for _, shape := range shapes {
			switch servers := shape.(type) {
			case map[string]any:
				inline, err := readMCPFromAnyPaths(map[string]any{"mcpServers": servers}, []string{"mcpServers"})
				add(inline, path, err)
			case string:
				if filepath.IsAbs(servers) {
					errs = append(errs, fmt.Errorf("Cursor plugin %s names MCP servers outside the plugin: %s", root, servers)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
					continue
				}
				readFile(filepath.FromSlash(servers), false)
			default:
				errs = append(errs, fmt.Errorf("Cursor plugin %s declares mcpServers of an unsupported type %T", root, shape)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
			}
		}
		break
	}
	if !declaresServers && !readFile(".mcp.json", true) {
		readFile("mcp.json", true)
	}
	return dedupMCPEntries(entries), errors.Join(errs...)
}
