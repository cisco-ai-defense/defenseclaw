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

	gatewayconnector "github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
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
	return readCodexPluginMCPServers(codexHome, data)
}

// ReadCodexPluginMCPServersFromConfig lists the MCP servers bundled by the
// Codex plugins that configData, the config.toml already read from
// codexHome, enables. The managed Windows enumerator reads config.toml as the
// account and passes its content here.
func ReadCodexPluginMCPServersFromConfig(codexHome string, configData []byte) ([]MCPServerEntry, error) {
	codexHome = strings.TrimSpace(codexHome)
	if !filepath.IsAbs(codexHome) {
		return nil, fmt.Errorf("Codex home %q is not absolute", codexHome) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
	}
	return readCodexPluginMCPServers(filepath.Clean(codexHome), configData)
}

// readCodexPluginMCPServers reads the MCP servers of the plugins that the
// config.toml content enables, from
// <codexHome>/plugins/cache/<marketplace>/<plugin>/<version>. Only a plugin
// whose table says enabled = true is read. Each server keeps its bare key as
// its name: Codex reports a plugin server's tools as mcp__<key>__<tool>. A
// server the bundled file marks enabled = false is kept and marked Disabled,
// since the Codex app can still start it. Servers read before an unreadable,
// invalid or unsafe source are returned with its error.
func readCodexPluginMCPServers(codexHome string, configData []byte) ([]MCPServerEntry, error) {
	var doc struct {
		Plugins map[string]struct {
			Enabled *bool `toml:"enabled"`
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
		entries, err := codexPluginRootMCPServers(filepath.Join(pluginDir, version))
		if err != nil {
			errs = append(errs, err)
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

// codexPluginActiveVersion is the version folder of the plugin at dir that
// Codex loads. Codex keeps no on-disk record of the active version, so this
// is the folder holding a regular .codex-plugin/plugin.json that was
// modified last, the later name on a tie: the rule the plugin skill
// inventory uses for the same folders. [NEEDS VERIFICATION] whether Codex
// prunes superseded versions or can load an older one.
func codexPluginActiveVersion(dir string) (string, error) {
	versions, err := readPluginChildDirs(dir, "Codex")
	active, activeAt := "", int64(0)
	for _, version := range versions {
		manifestDir, statErr := os.Lstat(filepath.Join(dir, version, filepath.Dir(codexPluginManifest)))
		if statErr != nil || !manifestDir.IsDir() {
			continue
		}
		manifest, statErr := os.Lstat(filepath.Join(dir, version, codexPluginManifest))
		if statErr != nil || !manifest.Mode().IsRegular() {
			continue
		}
		info, statErr := os.Lstat(filepath.Join(dir, version))
		if statErr != nil {
			continue
		}
		if at := info.ModTime().UnixNano(); active == "" || at > activeAt || at == activeAt && version > active {
			active, activeAt = version, at
		}
	}
	return active, err
}

// codexPluginRootMCPServers reads the mcpServers its .codex-plugin/plugin.json
// declares for the plugin at root: inline, or a file in the plugin such as
// ./.mcp.json. A plugin that declares none bundles none.
func codexPluginRootMCPServers(root string) ([]MCPServerEntry, error) {
	path, err := pluginRootFile(root, codexPluginManifest, "Codex")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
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
		source, err = pluginRootFile(root, filepath.FromSlash(declared), "Codex")
		if err == nil {
			data, err = readMCPConfigFile(source, maxMCPConfigFileBytes)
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
// or a link along it resolves outside root.
func pluginRootFile(root, rel, product string) (string, error) {
	path := filepath.Join(root, rel)
	if !strings.HasPrefix(path, root+string(filepath.Separator)) {
		return "", fmt.Errorf("%s plugin file %s is outside %s", product, rel, root)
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
		return "", fmt.Errorf("%s plugin file %s resolves outside %s", product, path, root)
	}
	return path, nil
}
