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
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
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
	home = strings.TrimSpace(home)
	if !filepath.IsAbs(home) {
		return nil, nil
	}
	plugins := filepath.Join(filepath.Clean(home), ".cursor", "plugins")
	out, cacheErr := cursorCachedPluginMCPServers(filepath.Join(plugins, "cache"))
	local, localErr := cursorLocalPluginMCPServers(filepath.Join(plugins, "local"))
	return dedupMCPEntries(append(out, local...)), errors.Join(cacheErr, localErr)
}

func cursorCachedPluginMCPServers(cache string) ([]MCPServerEntry, error) {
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
			entries, err := cursorPluginRootMCPServers(filepath.Join(pluginDir, version))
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
// left out without an error.
func cursorLocalPluginMCPServers(local string) ([]MCPServerEntry, error) {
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
		if !child.IsDir() {
			if child.Type()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
				continue
			}
			if realLocal == "" {
				if realLocal, err = winpath.EvalLinks(local); err != nil {
					errs = append(errs, err)
					break
				}
			}
			target, err := winpath.EvalLinks(root)
			if err != nil || !strings.HasPrefix(target, realLocal+string(filepath.Separator)) {
				continue
			}
			if info, err := os.Stat(target); err != nil || !info.IsDir() {
				continue
			}
		}
		if !cursorLocalPluginHasManifest(root) {
			continue
		}
		entries, err := cursorPluginRootMCPServers(root)
		if err != nil {
			errs = append(errs, err)
		}
		out = append(out, entries...)
	}
	return dedupMCPEntries(out), errors.Join(errs...)
}

func cursorLocalPluginHasManifest(root string) bool {
	for _, rel := range []string{filepath.Join(".cursor-plugin", "plugin.json"), "plugin.json"} {
		if info, err := os.Lstat(filepath.Join(root, rel)); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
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
// Cursor finished extracting most recently, or "" when there is none.
func cursorPluginActiveVersion(dir string) (string, error) {
	versions, err := readCursorPluginDir(dir)
	active, activeAt := "", int64(0)
	for _, version := range versions {
		marker, statErr := os.Lstat(filepath.Join(dir, version, cursorPluginCacheComplete))
		if statErr != nil || !marker.Mode().IsRegular() {
			continue
		}
		if at := marker.ModTime().UnixNano(); active == "" || at > activeAt || at == activeAt && version > active {
			active, activeAt = version, at
		}
	}
	return active, err
}

// cursorPluginRootMCPServers reads the MCP servers of the plugin at root:
// its .mcp.json, or else mcp.json, and the mcpServers of its manifest
// (.cursor-plugin/plugin.json for a Cursor plugin, plugin.json for an Agent
// Plugin), inline or as a file. ${CURSOR_PLUGIN_ROOT} is expanded.
func cursorPluginRootMCPServers(root string) ([]MCPServerEntry, error) {
	var errs []error
	var entries []MCPServerEntry
	expand := func(value string) string { return strings.ReplaceAll(value, "${CURSOR_PLUGIN_ROOT}", root) }
	add := func(found []MCPServerEntry, source string, err error) {
		for _, entry := range found {
			entry.Command, entry.URL, entry.CWD = expand(entry.Command), expand(entry.URL), expand(entry.CWD)
			for j := range entry.Args {
				entry.Args[j] = expand(entry.Args[j])
			}
			entry.Source, entry.SourceScope = source, "plugin"
			entries = append(entries, entry)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	readFile := func(rel string) bool {
		path, err := cursorPluginFile(root, rel)
		if errors.Is(err, fs.ErrNotExist) {
			return false
		}
		var found []MCPServerEntry
		if err == nil {
			found, err = readMCPFromDotMCPJSON(path)
		}
		add(found, path, err)
		return true
	}
	if !readFile(".mcp.json") {
		readFile("mcp.json")
	}
	for _, rel := range []string{filepath.Join(".cursor-plugin", "plugin.json"), "plugin.json"} {
		path, err := cursorPluginFile(root, rel)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var data []byte
		if err == nil {
			data, err = readMCPConfigFile(path, maxMCPConfigFileBytes)
		}
		var manifest map[string]any
		if err == nil {
			err = json.Unmarshal(data, &manifest)
		}
		if err != nil {
			errs = append(errs, err)
			break
		}
		switch servers := manifest["mcpServers"].(type) {
		case map[string]any:
			inline, err := readMCPFromAnyPaths(manifest, []string{"mcpServers"})
			add(inline, path, err)
		case string:
			if !filepath.IsAbs(servers) {
				readFile(filepath.FromSlash(servers))
			}
		}
		break
	}
	return dedupMCPEntries(entries), errors.Join(errs...)
}

// cursorPluginFile is the path of rel in the plugin at root, refused when it
// or a link along it resolves outside root.
func cursorPluginFile(root, rel string) (string, error) {
	path := filepath.Join(root, rel)
	if !strings.HasPrefix(path, root+string(filepath.Separator)) {
		return "", fmt.Errorf("Cursor plugin file %s is outside %s", rel, root) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	if _, err := os.Lstat(path); err != nil {
		return "", err
	}
	realRoot, err := winpath.EvalLinks(root)
	if err != nil {
		return "", err
	}
	realPath, err := winpath.EvalLinks(path)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(realPath, realRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("Cursor plugin file %s resolves outside %s", path, root) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	return path, nil
}
