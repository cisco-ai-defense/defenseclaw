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
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// claudePluginRegistryMaxBytes bounds installed_plugins.json.
const claudePluginRegistryMaxBytes = 4 << 20

// claudePluginMCPPrefix starts the server segment of a plugin MCP tool name:
// Claude Code calls the server kit-time of plugin usm-kit
// mcp__plugin_usm-kit_kit-time__<tool>.
const claudePluginMCPPrefix = "plugin_"

// claudePluginMCPServers lists the MCP servers the Claude Code plugins
// installed under claudeDir bundle: the .mcp.json at a plugin's install
// path, or mcpServers in its .claude-plugin/plugin.json, inline or as a
// file. Each is named plugin:<plugin>:<server>, whose tool-name form
// (MCPToolServerName) is the one Claude Code's tool names carry, with
// ${CLAUDE_PLUGIN_ROOT} expanded. The hooks match asset_policy.mcp rules
// against them: a server shipped in a plugin sidestepped a denied command
// rule (GAP-1191).
func claudePluginMCPServers(claudeDir string) []MCPServerEntry {
	data, err := readMCPConfigFile(filepath.Join(claudeDir, "plugins", "installed_plugins.json"), claudePluginRegistryMaxBytes)
	if err != nil {
		return nil
	}
	var registry struct {
		Plugins map[string]json.RawMessage `json:"plugins"`
	}
	if json.Unmarshal(data, &registry) != nil {
		return nil
	}
	ids := make([]string, 0, len(registry.Plugins))
	for id := range registry.Plugins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	type record struct {
		InstallPath string `json:"installPath"`
	}
	var out []MCPServerEntry
	for _, id := range ids {
		var records []record
		if json.Unmarshal(registry.Plugins[id], &records) != nil {
			var one record
			if json.Unmarshal(registry.Plugins[id], &one) != nil {
				continue
			}
			records = []record{one}
		}
		plugin, _, _ := strings.Cut(id, "@")
		if strings.TrimSpace(plugin) == "" {
			continue
		}
		for _, r := range records {
			root := strings.TrimSpace(r.InstallPath)
			if !filepath.IsAbs(root) {
				continue
			}
			for _, entry := range claudePluginRootMCPServers(filepath.Clean(root)) {
				entry.Name = "plugin:" + plugin + ":" + entry.Name
				out = append(out, entry)
			}
		}
	}
	return dedupMCPEntries(out)
}

// claudePluginRootMCPServers reads the MCP servers of the plugin at root.
func claudePluginRootMCPServers(root string) []MCPServerEntry {
	entries, _ := readMCPFromDotMCPJSON(filepath.Join(root, ".mcp.json"))
	if data, err := readMCPConfigFile(filepath.Join(root, ".claude-plugin", "plugin.json"), maxMCPConfigFileBytes); err == nil {
		var manifest map[string]any
		if json.Unmarshal(data, &manifest) == nil {
			switch servers := manifest["mcpServers"].(type) {
			case map[string]any:
				inline, _ := readMCPFromAnyPaths(manifest, []string{"mcpServers"})
				entries = append(entries, inline...)
			case string:
				if path := filepath.Join(root, filepath.FromSlash(servers)); !filepath.IsAbs(servers) &&
					strings.HasPrefix(filepath.Clean(path), root+string(filepath.Separator)) {
					file, _ := readMCPFromDotMCPJSON(path)
					entries = append(entries, file...)
				}
			}
		}
	}
	expand := func(value string) string { return strings.ReplaceAll(value, "${CLAUDE_PLUGIN_ROOT}", root) }
	for i := range entries {
		entries[i].Command, entries[i].URL, entries[i].CWD = expand(entries[i].Command), expand(entries[i].URL), expand(entries[i].CWD)
		for j := range entries[i].Args {
			entries[i].Args[j] = expand(entries[i].Args[j])
		}
	}
	return entries
}

// ReadClaudePluginMCPServersUnder lists, for inventory, the MCP servers the
// Claude Code plugins installed under claudeDir bundle, named
// plugin:<plugin>:<server> as claudePluginMCPServers names them. Only an
// install folder below claudeDir/plugins/cache, reached through real
// folders, is read; another install path is left out. A plugin that
// settings.json enabledPlugins sets to false, or that it leaves unset while
// the manifest sets defaultEnabled to false, keeps its servers, marked
// Disabled. Servers read before an unreadable, invalid or unsafe source are
// returned with its error.
func ReadClaudePluginMCPServersUnder(claudeDir string) ([]MCPServerEntry, error) {
	claudeDir = strings.TrimSpace(claudeDir)
	if !filepath.IsAbs(claudeDir) {
		return nil, nil
	}
	claudeDir = filepath.Clean(claudeDir)
	registryPath := filepath.Join(claudeDir, "plugins", "installed_plugins.json")
	if _, err := os.Lstat(registryPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	data, err := readMCPConfigFile(registryPath, claudePluginRegistryMaxBytes)
	if err != nil {
		return nil, err
	}
	var registry struct {
		Plugins map[string]json.RawMessage `json:"plugins"`
	}
	if err := json.Unmarshal(data, &registry); err != nil {
		return nil, err
	}
	var errs []error
	var settings struct {
		EnabledPlugins map[string]bool `json:"enabledPlugins"`
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")
	if settingsData, err := readMCPConfigFile(settingsPath, maxMCPConfigFileBytes); err == nil {
		if err := json.Unmarshal(settingsData, &settings); err != nil {
			errs = append(errs, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	ids := make([]string, 0, len(registry.Plugins))
	for id := range registry.Plugins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	type record struct {
		InstallPath string `json:"installPath"`
	}
	cache := filepath.Join(claudeDir, "plugins", "cache")
	var out []MCPServerEntry
	for _, id := range ids {
		var records []record
		if json.Unmarshal(registry.Plugins[id], &records) != nil {
			var one record
			if err := json.Unmarshal(registry.Plugins[id], &one); err != nil {
				errs = append(errs, err)
				continue
			}
			records = []record{one}
		}
		plugin, _, _ := strings.Cut(id, "@")
		if strings.TrimSpace(plugin) == "" || strings.ContainsAny(plugin, `:/\`) {
			continue
		}
		enabled, set := settings.EnabledPlugins[id]
		for _, r := range records {
			root := strings.TrimSpace(r.InstallPath)
			if !filepath.IsAbs(root) {
				continue
			}
			root = filepath.Clean(root)
			if rel, err := filepath.Rel(cache, root); err != nil || rel == "." || !filepath.IsLocal(rel) {
				continue
			}
			present, err := realPluginDirs(cache, root, "Claude Code")
			if err != nil {
				errs = append(errs, err)
			}
			if !present {
				continue
			}
			entries, defaultOff, err := claudePluginRootMCPServersWithStatus(root)
			if err != nil {
				errs = append(errs, err)
			}
			disabled := set && !enabled || !set && defaultOff
			for _, entry := range entries {
				entry.Name = "plugin:" + plugin + ":" + entry.Name
				entry.SourceScope = "plugin"
				entry.Disabled = entry.Disabled || disabled
				out = append(out, entry)
			}
		}
	}
	out = dedupMCPEntries(out)
	if len(out) > codexPluginServersMax {
		out = out[:codexPluginServersMax]
		errs = append(errs, fmt.Errorf("Claude Code plugins under %s bundle more than %d MCP servers", cache, codexPluginServersMax))
	}
	return out, errors.Join(errs...)
}

// claudePluginRootMCPServersWithStatus is claudePluginRootMCPServers that
// refuses a file resolving outside the plugin and reports a source that
// could not be read. As Claude Code loads them, .mcp.json comes first, then
// each shape the manifest mcpServers declares in order (a file, an inline
// map, or an array of either), and a name declared later replaces an earlier
// one. An MCP bundle (.mcpb, .dxt or a URL) is not read and is reported, so
// the inventory is incomplete rather than silently short. defaultOff reports
// a manifest that sets defaultEnabled to false.
func claudePluginRootMCPServersWithStatus(root string) (entries []MCPServerEntry, defaultOff bool, _ error) {
	var errs []error
	readFile := func(rel string) {
		path, err := pluginRootFile(root, rel, "Claude Code")
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		var found []MCPServerEntry
		if err == nil {
			found, err = readMCPFromDotMCPJSON(path)
		}
		for index := range found {
			found[index].Source = path
		}
		entries = append(entries, found...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	readFile(".mcp.json")
	manifestPath, err := pluginRootFile(root, filepath.Join(".claude-plugin", "plugin.json"), "Claude Code")
	if err == nil {
		var data []byte
		data, err = readMCPConfigFile(manifestPath, maxMCPConfigFileBytes)
		var manifest map[string]any
		if err == nil {
			err = json.Unmarshal(data, &manifest)
		}
		if err == nil {
			defaultOff = manifest["defaultEnabled"] == false
			declared := []any{manifest["mcpServers"]}
			if list, ok := manifest["mcpServers"].([]any); ok {
				declared = list
			}
			for _, shape := range declared {
				switch servers := shape.(type) {
				case map[string]any:
					inline, inlineErr := readMCPFromAnyPaths(map[string]any{"mcpServers": servers}, []string{"mcpServers"})
					for index := range inline {
						inline[index].Source = manifestPath
					}
					entries = append(entries, inline...)
					if inlineErr != nil {
						errs = append(errs, inlineErr)
					}
				case string:
					lower := strings.ToLower(servers)
					switch {
					case strings.HasSuffix(lower, ".mcpb") || strings.HasSuffix(lower, ".dxt") || strings.Contains(lower, "://"):
						errs = append(errs, fmt.Errorf("Claude Code plugin %s declares an MCP bundle that is not read: %s", root, servers)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
					case filepath.IsAbs(servers):
						errs = append(errs, fmt.Errorf("Claude Code plugin %s names MCP servers outside the plugin: %s", root, servers)) //nolint:staticcheck // Preserve the product name in this operator diagnostic.
					default:
						readFile(filepath.FromSlash(servers))
					}
				}
			}
		}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	expand := func(value string) string { return strings.ReplaceAll(value, "${CLAUDE_PLUGIN_ROOT}", root) }
	for i := range entries {
		entries[i].Command, entries[i].URL, entries[i].CWD = expand(entries[i].Command), expand(entries[i].URL), expand(entries[i].CWD)
		for j := range entries[i].Args {
			entries[i].Args[j] = expand(entries[i].Args[j])
		}
	}
	return lastDeclaredMCPEntries(entries), defaultOff, errors.Join(errs...)
}

// lastDeclaredMCPEntries keeps, for each name, the entry declared last, at
// the position the name first appeared.
func lastDeclaredMCPEntries(entries []MCPServerEntry) []MCPServerEntry {
	index := make(map[string]int, len(entries))
	out := make([]MCPServerEntry, 0, len(entries))
	for _, entry := range entries {
		if at, ok := index[entry.Name]; ok {
			out[at] = entry
			continue
		}
		index[entry.Name] = len(out)
		out = append(out, entry)
	}
	return out
}

// lookupClaudePluginMCPServer finds the plugin server a Claude Code tool call
// names (plugin_<plugin>_<server>, or the configured plugin:<plugin>:<server>).
func lookupClaudePluginMCPServer(claudeDir, name string) (MCPServerEntry, bool) {
	name = strings.TrimSpace(name)
	if !strings.HasPrefix(name, claudePluginMCPPrefix) && !strings.HasPrefix(name, "plugin:") {
		return MCPServerEntry{}, false
	}
	return lookupMCPToolServer("claudecode", claudePluginMCPServers(claudeDir), name)
}
