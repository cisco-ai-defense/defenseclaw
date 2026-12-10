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
	"bytes"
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

	gatewayconnector "github.com/defenseclaw/defenseclaw/internal/gateway/connector/connectormeta"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	"golang.org/x/mod/semver"
)

// pluginDirEntriesMax bounds each level of a plugin cache walk.
const pluginDirEntriesMax = 256

// codexPluginServersMax bounds the plugin MCP servers read for one Codex home.
const codexPluginServersMax = 256

// codexPluginManifest is the manifest every Codex plugin version holds.
var codexPluginManifest = filepath.Join(".codex-plugin", "plugin.json")

// ReadCodexPluginMCPServersUnderHome lists the MCP servers bundled by the
// Codex plugins that home's .codex/config.toml enables. A missing
// config.toml enables none.
func ReadCodexPluginMCPServersUnderHome(home string) ([]MCPServerEntry, error) {
	home = strings.TrimSpace(home)
	if !filepath.IsAbs(home) {
		return nil, nil
	}
	codexHome := filepath.Join(filepath.Clean(home), ".codex")
	path := filepath.Join(codexHome, "config.toml")
	if err := managed.RequireWindowsGatewayPathOutsideUserProfiles(path); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	data, ok := gatewayconnector.ReadStableInventoryFile(path, maxCodexInventoryConfigBytes)
	if !ok {
		return nil, fmt.Errorf("Codex MCP config is unavailable, unstable, unsafe, or exceeds %d bytes: %s", maxCodexInventoryConfigBytes, path) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	return readCodexPluginMCPServers(codexHome, data, PluginFileAccess{})
}

// ReadCodexPluginMCPServersFromConfig lists the MCP servers bundled by the
// Codex plugins that configData, the config.toml already read from
// codexHome, enables, resolving links and reading files through files. The
// managed Windows enumerator reads config.toml as the account and passes its
// content here.
func ReadCodexPluginMCPServersFromConfig(codexHome string, configData []byte, files PluginFileAccess) ([]MCPServerEntry, error) {
	codexHome = strings.TrimSpace(codexHome)
	if !filepath.IsAbs(codexHome) {
		return nil, fmt.Errorf("Codex home %q is not absolute", codexHome) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	return readCodexPluginMCPServers(filepath.Clean(codexHome), configData, files)
}

// PluginFileAccess is how the plugin MCP readers resolve a link and read a
// file. The zero value follows links as the system opens them
// (winpath.EvalLinks) and reads with readMCPConfigFile, or on macOS and
// Linux through the plugin root (readPluginRootFile). The managed Windows
// enumerator reads an account's plugins as LocalSystem and supplies its own,
// which refuses a link to a share and reads the file through a handle opened
// below the plugin root.
type PluginFileAccess struct {
	// EvalLinks returns path with every link on the way resolved.
	EvalLinks func(path string) (string, error)
	// ReadFile reads path, a file below root, refusing more than limit
	// bytes. A missing file is fs.ErrNotExist.
	ReadFile func(root, path string, limit int64) ([]byte, error)
	// ReportSkippedLinks reports a linked local plugin that is left out as
	// an error, so a caller that publishes the servers marks them
	// incomplete rather than silently short.
	ReportSkippedLinks bool
}

func (a PluginFileAccess) evalLinks(path string) (string, error) {
	if a.EvalLinks != nil {
		return a.EvalLinks(path)
	}
	return winpath.EvalLinks(path)
}

// readFile reads path, a plugin file pluginRootFile placed below root,
// without a leading UTF-8 BOM.
func (a PluginFileAccess) readFile(root, path string, limit int64) ([]byte, error) {
	var data []byte
	var err error
	switch {
	case a.ReadFile != nil:
		data, err = a.ReadFile(root, path, limit)
	case runtime.GOOS == "windows":
		data, err = readMCPConfigFile(path, limit)
	default:
		data, err = readPluginRootFile(root, path, limit)
	}
	return bytes.TrimPrefix(data, utf8BOM), err
}

// readConfigFile reads path, an agent file under dir that may be a link
// out of it (a settings file kept with the user's dotfiles), without a
// leading UTF-8 BOM.
func (a PluginFileAccess) readConfigFile(dir, path string, limit int64) ([]byte, error) {
	var data []byte
	var err error
	if a.ReadFile != nil {
		data, err = a.ReadFile(dir, path, limit)
	} else {
		data, err = readMCPConfigFile(path, limit)
	}
	return bytes.TrimPrefix(data, utf8BOM), err
}

// readPluginRootFile reads path, a file below root, opening it relative to
// an open handle on root: a link swapped in after its links were resolved
// that leads out of root is refused, not followed. A link that stays below
// root is followed, as pluginRootFile allowed. The links are resolved here
// first because os.Root refuses every absolute link, even one to a file
// below root. The folder opened must be the one resolved: a link swapped in
// for it in between would open its target as the root.
func readPluginRootFile(root, path string, limit int64) ([]byte, error) {
	realRoot, err := winpath.EvalLinks(root)
	if err != nil {
		return nil, err
	}
	resolved, err := os.Lstat(realRoot)
	if err != nil {
		return nil, err
	}
	if !resolved.IsDir() {
		return nil, fmt.Errorf("plugin folder %s is not a folder", root)
	}
	realPath, err := winpath.EvalLinks(path)
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(realRoot, realPath)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("plugin file %s is outside %s", path, root)
	}
	dir, err := openPluginRoot(realRoot)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	opened, err := dir.Stat(".")
	if err != nil {
		return nil, err
	}
	if !os.SameFile(resolved, opened) {
		return nil, fmt.Errorf("plugin folder %s changed while it was opened", root)
	}
	f, err := dir.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readMCPConfigHandle(f, path, limit)
}

// openPluginRoot is os.OpenRoot; tests replace it.
var openPluginRoot = os.OpenRoot

// readDotMCPJSON parses the .mcp.json-shaped file at path below root.
func (a PluginFileAccess) readDotMCPJSON(root, path string) ([]MCPServerEntry, error) {
	data, err := a.readFile(root, path, maxMCPConfigFileBytes)
	if err != nil {
		return nil, err
	}
	return parseDotMCPJSON(data)
}

// readCodexPluginMCPServers reads the MCP servers of the plugins that the
// config.toml content enables, from
// <codexHome>/plugins/cache/<marketplace>/<plugin>/<version>. Only a plugin
// whose table says enabled = true is read. Each server keeps its bare key as
// its name: Codex reports a plugin server's tools as mcp__<key>__<tool>. A
// server that is off is kept and marked Disabled, since the Codex app can
// still start it. Whether it is off follows Codex
// (apply_plugin_mcp_server_enablement in codex-rs/core-plugins): the
// [plugins."<id>".mcp_servers.<key>] enabled of config.toml when set, else
// the bundled file's enabled. Servers read before an unreadable, invalid or
// unsafe source are returned with its error.
func readCodexPluginMCPServers(codexHome string, configData []byte, files PluginFileAccess) ([]MCPServerEntry, error) {
	var doc struct {
		Plugins map[string]struct {
			Enabled    *bool `toml:"enabled"`
			MCPServers map[string]struct {
				Enabled *bool `toml:"enabled"`
			} `toml:"mcp_servers"`
		} `toml:"plugins"`
	}
	if err := tomlUnmarshal(configData, &doc); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(doc.Plugins))
	for id, plugin := range doc.Plugins {
		if plugin.Enabled != nil && *plugin.Enabled {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	cache := filepath.Join(codexHome, "plugins", "cache")
	var errs []error
	var out []MCPServerEntry
	for _, id := range ids {
		name, marketplace, _ := strings.Cut(id, "@")
		if !codexPluginIDPart(name) || !codexPluginIDPart(marketplace) {
			continue
		}
		pluginDir := filepath.Join(cache, marketplace, name)
		present, err := realPluginDirs(cache, pluginDir, "Codex")
		if err != nil {
			errs = append(errs, err)
		}
		if !present {
			continue
		}
		version, err := codexPluginActiveVersion(pluginDir)
		if err != nil {
			errs = append(errs, err)
		}
		if version == "" {
			continue
		}
		entries, err := codexPluginRootMCPServers(filepath.Join(pluginDir, version), files)
		if err != nil {
			errs = append(errs, err)
		}
		for index := range entries {
			if enabled := doc.Plugins[id].MCPServers[entries[index].Name].Enabled; enabled != nil {
				entries[index].Disabled = !*enabled
			}
		}
		out = append(out, entries...)
	}
	out = dedupMCPEntries(out)
	if len(out) > codexPluginServersMax {
		out = out[:codexPluginServersMax]
		errs = append(errs, fmt.Errorf("Codex plugins under %s bundle more than %d MCP servers", cache, codexPluginServersMax)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	return out, errors.Join(errs...)
}

// codexPluginIDPart reports whether a plugin or marketplace name of a
// [plugins."<plugin>@<marketplace>"] table can name a cache folder.
func codexPluginIDPart(value string) bool {
	if value == "" || value == "." || value == ".." || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if r != '-' && r != '_' && r != '.' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// codexPluginLocalVersion is the version folder Codex loads ahead of any
// other.
const codexPluginLocalVersion = "local"

// codexPluginActiveVersion is the version folder of the plugin at dir that
// Codex loads, chosen as Codex chooses it (active_plugin_version in
// codex-rs/core-plugin-common): "local" when present, else the highest
// version, semantic versions compared as such and any other pair by name.
// Only a folder name Codex accepts as a version is a candidate.
func codexPluginActiveVersion(dir string) (string, error) {
	versions, err := readPluginChildDirs(dir, "Codex")
	candidates := versions[:0]
	for _, version := range versions {
		if version == codexPluginLocalVersion {
			return version, err
		}
		if codexPluginVersionSegment(version) {
			candidates = append(candidates, version)
		}
	}
	if len(candidates) == 0 {
		return "", err
	}
	sort.SliceStable(candidates, func(i, j int) bool { return compareCodexPluginVersions(candidates[i], candidates[j]) < 0 })
	return candidates[len(candidates)-1], err
}

// codexPluginVersionSegment reports whether Codex accepts name as a plugin
// version folder.
func codexPluginVersionSegment(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		if r != '-' && r != '_' && r != '.' && r != '+' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// compareCodexPluginVersions orders two version folders as Codex does: by
// semantic version when both are one (MAJOR.MINOR.PATCH, with an optional
// pre-release and build), else by name.
func compareCodexPluginVersions(left, right string) int {
	l, lok := codexPluginSemver(left)
	r, rok := codexPluginSemver(right)
	if lok && rok {
		if c := semver.Compare(l, r); c != 0 {
			return c
		}
	}
	return strings.Compare(left, right)
}

// codexPluginSemver is version in golang.org/x/mod/semver form when it is a
// complete semantic version; that package also accepts v1 and v1.2, which
// Codex does not.
func codexPluginSemver(version string) (string, bool) {
	core, _, _ := strings.Cut(version, "+")
	core, _, _ = strings.Cut(core, "-")
	if strings.Count(core, ".") != 2 || !semver.IsValid("v"+version) {
		return "", false
	}
	return "v" + version, true
}

// codexPluginRootMCPServers reads the mcpServers its .codex-plugin/plugin.json
// declares for the plugin at root: inline, or a file in the plugin such as
// ./.mcp.json. A plugin that declares none bundles none; a file the manifest
// names that is missing is reported.
func codexPluginRootMCPServers(root string, files PluginFileAccess) ([]MCPServerEntry, error) {
	path, err := pluginRootFile(files, root, codexPluginManifest, "Codex")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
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
		return nil, err
	}
	source := path
	var servers map[string]any
	switch declared := manifest["mcpServers"].(type) {
	case nil:
		return nil, nil
	case map[string]any:
		servers = declared
	case string:
		if filepath.IsAbs(declared) {
			return nil, fmt.Errorf("Codex plugin %s names MCP servers outside the plugin: %s", root, declared) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
		}
		source, err = pluginRootFile(files, root, filepath.FromSlash(declared), "Codex")
		if err == nil {
			data, err = files.readFile(root, source, maxMCPConfigFileBytes)
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, missingPluginFile("Codex", root, declared, err)
		}
		var file map[string]any
		if err == nil {
			err = json.Unmarshal(data, &file)
		}
		if err != nil {
			return nil, err
		}
		servers = file
		if wrapped, ok := file["mcpServers"]; ok {
			servers, _ = wrapped.(map[string]any)
			if servers == nil {
				return nil, fmt.Errorf("Codex plugin MCP file %s has an invalid mcpServers", source) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
			}
		}
	default:
		return nil, fmt.Errorf("Codex plugin manifest %s has an invalid mcpServers", path) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	encoded, err := json.Marshal(servers)
	if err != nil {
		return nil, err
	}
	entries, err := parseMCPServersJSON(encoded)
	if err != nil {
		return nil, err
	}
	for index := range entries {
		if raw, ok := servers[entries[index].Name].(map[string]any); ok {
			if enabled, ok := raw["enabled"].(bool); ok && !enabled {
				entries[index].Disabled = true
			}
		}
		entries[index].Source, entries[index].SourceScope = source, "plugin"
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}

// realPluginDirs reports whether dir exists below root with every folder
// from root down to it a real folder: a link along the way could lead the
// walk out of the plugin cache, and is reported.
func realPluginDirs(root, dir, product string) (bool, error) {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false, fmt.Errorf("%s plugin folder %s is outside %s", product, dir, root)
	}
	current := root
	for _, part := range append([]string{""}, strings.Split(rel, string(filepath.Separator))...) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return false, fmt.Errorf("%s plugin folder %s is a link", product, current)
		}
		if !info.IsDir() {
			return false, fmt.Errorf("%s plugin folder %s is not a directory", product, current)
		}
	}
	return true, nil
}

// readPluginChildDirs lists the sorted real child folders of dir, at most
// pluginDirEntriesMax of them. A linked child is left out and reported.
func readPluginChildDirs(dir, product string) ([]string, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s plugin folder %s is not a directory", product, dir)
	}
	f, err := os.Open(dir) // #nosec G304 -- folder under the user's agent plugin cache
	if err != nil {
		return nil, err
	}
	defer f.Close()
	children, err := f.ReadDir(pluginDirEntriesMax + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var errs []error
	if len(children) > pluginDirEntriesMax {
		children = children[:pluginDirEntriesMax]
		errs = append(errs, fmt.Errorf("%s plugin folder %s has more than %d entries", product, dir, pluginDirEntriesMax))
	}
	names := make([]string, 0, len(children))
	for _, child := range children {
		name := child.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		switch {
		case child.Type()&fs.ModeSymlink != 0:
			errs = append(errs, fmt.Errorf("%s plugin folder %s is a link", product, filepath.Join(dir, name)))
		case child.IsDir():
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, errors.Join(errs...)
}

// pluginRootFile is the path of rel in the plugin at root, refused when it
// or a link along it resolves outside root. Links are resolved through
// files before anything opens the path, so a link to a share is refused
// before it is followed. A missing file is fs.ErrNotExist.
func pluginRootFile(files PluginFileAccess, root, rel, product string) (string, error) {
	path := filepath.Join(root, rel)
	if !strings.HasPrefix(path, root+string(filepath.Separator)) {
		return "", fmt.Errorf("%s plugin file %s is outside %s", product, rel, root)
	}
	realRoot, err := files.evalLinks(root)
	if err != nil {
		return "", err
	}
	realPath, err := files.evalLinks(path)
	if err != nil {
		return "", err
	}
	if !pluginPathBelow(runtime.GOOS, realRoot, realPath) {
		return "", fmt.Errorf("%s plugin file %s resolves outside %s", product, path, root)
	}
	return path, nil
}

// pluginPathBelow reports whether path lies strictly below root. On Windows
// names compare as NTFS compares them, whatever the case or separator a
// resolved path is spelled with (winpath.ElementsBelow).
func pluginPathBelow(goos, root, path string) bool {
	if goos == "windows" {
		_, err := winpath.ElementsBelow(root, path)
		return err == nil
	}
	return strings.HasPrefix(path, root+"/")
}

// missingPluginFile reports a server file a plugin manifest names that does
// not exist. It does not wrap err, so a caller that skips fs.ErrNotExist
// (an absent optional source) still reports it.
func missingPluginFile(product, root, rel string, err error) error {
	return fmt.Errorf("%s plugin %s names MCP server file %s, which cannot be read: %v", product, root, rel, err)
}
