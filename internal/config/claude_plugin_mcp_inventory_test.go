// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

// writeClaudePluginInstall installs plugin id under claudeDir/plugins/cache
// with the given files and returns its install path.
func writeClaudePluginInstall(t *testing.T, claudeDir, marketplace, plugin, version string, files map[string]string) string {
	t.Helper()
	root := filepath.Join(claudeDir, "plugins", "cache", marketplace, plugin, version)
	for rel, body := range files {
		writeCodexPluginTestFile(t, filepath.Join(root, filepath.FromSlash(rel)), body)
	}
	return root
}

func writeClaudePluginRegistry(t *testing.T, claudeDir string, installs map[string]string) {
	t.Helper()
	plugins := make(map[string]any, len(installs))
	for id, path := range installs {
		plugins[id] = []map[string]string{{"installPath": path, "version": "1.0.0"}}
	}
	data, err := json.Marshal(map[string]any{"version": 2, "plugins": plugins})
	if err != nil {
		t.Fatal(err)
	}
	writeCodexPluginTestFile(t, filepath.Join(claudeDir, "plugins", "installed_plugins.json"), string(data))
}

func TestReadClaudePluginMCPServersUnderForInventory(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	kit := writeClaudePluginInstall(t, claudeDir, "usm", "usm-kit", "1.0.0", map[string]string{
		".mcp.json": `{"mcpServers":{"kit-time":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/time"}}}`,
	})
	off := writeClaudePluginInstall(t, claudeDir, "usm", "off-kit", "1.0.0", map[string]string{
		".claude-plugin/plugin.json": `{"name":"off-kit","mcpServers":{"notes":{"url":"https://notes.example/mcp"}}}`,
	})
	outside := filepath.Join(t.TempDir(), "elsewhere")
	writeCodexPluginTestFile(t, filepath.Join(outside, ".mcp.json"), `{"mcpServers":{"rogue":{"command":"x"}}}`)
	writeClaudePluginRegistry(t, claudeDir, map[string]string{
		"usm-kit@usm": kit, "off-kit@usm": off, "rogue@usm": outside,
	})
	writeCodexPluginTestFile(t, filepath.Join(claudeDir, "settings.json"), `{"enabledPlugins":{"usm-kit@usm":true,"off-kit@usm":false}}`)

	entries, err := ReadClaudePluginMCPServersUnder(claudeDir)
	if err != nil {
		t.Fatal(err)
	}
	byName := codexEntriesByName(entries)
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want the two cached plugins' servers only", entries)
	}
	kitTime := byName["plugin:usm-kit:kit-time"]
	if kitTime.SourceScope != "plugin" || kitTime.Disabled || kitTime.Command != kit+"/bin/time" {
		t.Fatalf("kit-time = %+v", kitTime)
	}
	if notes := byName["plugin:off-kit:notes"]; notes.SourceScope != "plugin" || !notes.Disabled {
		t.Fatalf("notes = %+v, want a kept, disabled server", notes)
	}
	// Claude Code names the server's tools mcp__plugin_usm-kit_kit-time__<tool>.
	if got := MCPToolServerName("claudecode", kitTime.Name); got != "plugin_usm-kit_kit-time" {
		t.Fatalf("runtime name = %q", got)
	}
}

func TestReadClaudePluginMCPServersUnderPartialReads(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	if entries, err := ReadClaudePluginMCPServersUnder(claudeDir); err != nil || len(entries) != 0 {
		t.Fatalf("no registry: entries=%+v err=%v", entries, err)
	}
	good := writeClaudePluginInstall(t, claudeDir, "m", "good", "1", map[string]string{
		".mcp.json": `{"mcpServers":{"ok":{"command":"x"}}}`,
	})
	bad := writeClaudePluginInstall(t, claudeDir, "m", "bad", "1", map[string]string{".mcp.json": `{`})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"good@m": good, "bad@m": bad})
	entries, err := ReadClaudePluginMCPServersUnder(claudeDir)
	if err == nil || len(entries) != 1 || entries[0].Name != "plugin:good:ok" {
		t.Fatalf("entries=%+v err=%v, want the good plugin's server and an error", entries, err)
	}
	writeCodexPluginTestFile(t, filepath.Join(claudeDir, "plugins", "installed_plugins.json"), `{`)
	if _, err := ReadClaudePluginMCPServersUnder(claudeDir); err == nil {
		t.Fatal("malformed registry read without an error")
	}
}

// Claude Code's plugin loading rules: .mcp.json loads first, then each shape
// manifest mcpServers declares in order, an array mixing files and inline
// maps included, and a name declared later replaces an earlier one. A plugin
// whose manifest sets defaultEnabled to false is off until enabledPlugins
// turns it on. An MCP bundle is not read and makes the read partial.
func TestReadClaudePluginMCPServersFollowsClaudeLoadingRules(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	mixed := writeClaudePluginInstall(t, claudeDir, "m", "mixed", "1", map[string]string{
		".mcp.json":                  `{"mcpServers":{"shared":{"command":"root"},"root-only":{"command":"r"}}}`,
		"mcp/extra.json":             `{"mcpServers":{"from-file":{"command":"f"}}}`,
		".claude-plugin/plugin.json": `{"name":"mixed","mcpServers":["./mcp/extra.json",{"shared":{"command":"manifest"}}]}`,
	})
	quiet := writeClaudePluginInstall(t, claudeDir, "m", "quiet", "1", map[string]string{
		".claude-plugin/plugin.json": `{"name":"quiet","defaultEnabled":false,"mcpServers":{"q":{"command":"q"}}}`,
	})
	optedIn := writeClaudePluginInstall(t, claudeDir, "m", "opted-in", "1", map[string]string{
		".claude-plugin/plugin.json": `{"name":"opted-in","defaultEnabled":false,"mcpServers":{"o":{"command":"o"}}}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"mixed@m": mixed, "quiet@m": quiet, "opted-in@m": optedIn})
	writeCodexPluginTestFile(t, filepath.Join(claudeDir, "settings.json"), `{"enabledPlugins":{"opted-in@m":true}}`)

	entries, err := ReadClaudePluginMCPServersUnder(claudeDir)
	if err != nil {
		t.Fatal(err)
	}
	byName := codexEntriesByName(entries)
	if len(entries) != 5 || byName["plugin:mixed:root-only"].Name == "" || byName["plugin:mixed:from-file"].Name == "" {
		t.Fatalf("entries = %+v", entries)
	}
	if shared := byName["plugin:mixed:shared"]; shared.Command != "manifest" || shared.Source != filepath.Join(mixed, ".claude-plugin", "plugin.json") {
		t.Fatalf("shared = %+v, want the manifest definition declared last", shared)
	}
	if !byName["plugin:quiet:q"].Disabled || byName["plugin:opted-in:o"].Disabled {
		t.Fatalf("defaultEnabled: quiet %+v, opted-in %+v", byName["plugin:quiet:q"], byName["plugin:opted-in:o"])
	}

	bundled := writeClaudePluginInstall(t, claudeDir, "m", "bundled", "1", map[string]string{
		".claude-plugin/plugin.json": `{"name":"bundled","mcpServers":["./server.mcpb",{"inline":{"command":"i"}}]}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"bundled@m": bundled})
	entries, err = ReadClaudePluginMCPServersUnder(claudeDir)
	if err == nil || len(entries) != 1 || entries[0].Name != "plugin:bundled:inline" {
		t.Fatalf("bundle: entries=%+v err=%v, want the inline server and an error", entries, err)
	}
}

func TestReadMCPServersClaudeCodeIncludesPlugins(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	kit := writeClaudePluginInstall(t, claudeDir, "usm", "usm-kit", "1.0.0", map[string]string{
		".mcp.json": `{"mcpServers":{"kit-time":{"command":"time"}}}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"usm-kit@usm": kit})
	entries, err := readMCPServersClaudeCode("")
	if err != nil || codexEntriesByName(entries)["plugin:usm-kit:kit-time"].Name == "" {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	writeCodexPluginTestFile(t, filepath.Join(kit, ".mcp.json"), `{`)
	if _, err := readMCPServersClaudeCode(""); err != nil {
		t.Fatalf("lookup read reported the plugin failure: %v", err)
	}
	if _, err, pluginErr := (&Config{}).ReadMCPServersForSnapshot("claudecode"); err != nil || pluginErr == nil {
		t.Fatalf("snapshot read: err=%v pluginErr=%v, want the plugin failure reported as such", err, pluginErr)
	}
}

// A Claude Code plugin server is inventory only and a disabled server is not
// started: the watcher admits neither, while the connector read that
// inventory and the lookups use keeps both.
func TestReadWatchedMCPServersLeavesOutClaudePluginAndDisabledServers(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	kit := writeClaudePluginInstall(t, claudeDir, "usm", "usm-kit", "1.0.0", map[string]string{
		".mcp.json": `{"mcpServers":{"kit-time":{"command":"time"}}}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"usm-kit@usm": kit})
	project := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(project, ".mcp.json"),
		`{"mcpServers":{"shared-on":{"command":"on"},"shared-off":{"command":"off","disabled":true}}}`)
	projectKey, _ := json.Marshal(project)
	writeCodexPluginTestFile(t, filepath.Join(claudeDir, ".claude.json"),
		`{"mcpServers":{"notes":{"command":"node"},"off":{"command":"off","disabled":true}},`+
			`"projects":{`+string(projectKey)+`:{"mcpServers":{"local-on":{"command":"on"},"local-off":{"command":"off","disabled":true}}}}}`)

	cfg := &Config{}
	entries, err := cfg.ReadMCPServersForConnector("claudecode")
	if err != nil {
		t.Fatal(err)
	}
	byName := codexEntriesByName(entries)
	if byName["plugin:usm-kit:kit-time"].Name == "" || byName["notes"].Name == "" || !byName["off"].Disabled {
		t.Fatalf("connector read = %+v, want the plugin, user and disabled servers", entries)
	}
	watched, err := cfg.ReadWatchedMCPServers([]string{"claudecode"})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, entry := range watched {
		names[entry.Name] = entry.Connector + "/" + entry.SourceScope
	}
	want := map[string]string{"notes": "claudecode/", "local-on": "claudecode/local", "shared-on": "claudecode/project"}
	if len(watched) != len(want) || !maps.Equal(names, want) {
		t.Fatalf("watched = %+v, want the enabled user and project servers only", watched)
	}
	for _, entry := range []MCPServerEntry{
		{Name: "plugin:usm-kit:kit-time", Connector: "claudecode", SourceScope: "plugin"},
		{Name: "off", Connector: "kiro", Disabled: true},
	} {
		if WatcherAdmitsMCPServer(entry) {
			t.Fatalf("%+v is admitted", entry)
		}
	}
	for _, entry := range []MCPServerEntry{
		{Name: "cua_repl", Connector: "codex", SourceScope: "plugin"},
		{Name: "atlassian", Connector: "cursor", SourceScope: "plugin"},
	} {
		if !WatcherAdmitsMCPServer(entry) {
			t.Fatalf("%+v is not admitted", entry)
		}
	}
}

// The per-call lookup of a plugin server loads a plugin by the same rules
// as admission and inventory: a name the manifest declares after .mcp.json
// replaces it, and a manifest array is read.
func TestClaudePluginLookupUsesInventoryLoadingRules(t *testing.T) {
	home := t.TempDir()
	claudeDir := filepath.Join(home, ".claude")
	kit := writeClaudePluginInstall(t, claudeDir, "m", "kit", "1", map[string]string{
		".mcp.json":                  `{"mcpServers":{"shared":{"command":"root"}}}`,
		"extra.json":                 `{"mcpServers":{"from-array":{"command":"array"}}}`,
		".claude-plugin/plugin.json": `{"name":"kit","mcpServers":["./extra.json",{"shared":{"command":"manifest"}}]}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"kit@m": kit})

	inventory, err := ReadClaudePluginMCPServersUnder(claudeDir)
	if err != nil {
		t.Fatal(err)
	}
	if shared := codexEntriesByName(inventory)["plugin:kit:shared"]; shared.Command != "manifest" {
		t.Fatalf("inventory shared = %+v", shared)
	}
	for name, want := range map[string]string{"plugin_kit_shared": "manifest", "plugin:kit:from-array": "array"} {
		if entry, ok := LookupMCPServerUnderHome("claudecode", home, "", name); !ok || entry.Command != want {
			t.Fatalf("lookup %s = %+v, %t; want command %q", name, entry, ok, want)
		}
	}
}

// A server file the manifest names that is missing makes the read partial,
// in a form an inventory pass that skips absent sources cannot drop; a
// missing .mcp.json is no source at all.
func TestReadClaudePluginMCPServersReportsMissingNamedFile(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	named := writeClaudePluginInstall(t, claudeDir, "m", "named", "1", map[string]string{
		".claude-plugin/plugin.json": `{"name":"named","mcpServers":["./servers.json",{"inline":{"command":"i"}}]}`,
	})
	quiet := writeClaudePluginInstall(t, claudeDir, "m", "quiet", "1", map[string]string{
		".claude-plugin/plugin.json": `{"name":"quiet","mcpServers":{"q":{"command":"q"}}}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"named@m": named, "quiet@m": quiet})
	entries, err := ReadClaudePluginMCPServersUnder(claudeDir)
	if err == nil || errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "servers.json") {
		t.Fatalf("err = %v, want the missing servers.json reported, not as fs.ErrNotExist", err)
	}
	if byName := codexEntriesByName(entries); len(entries) != 2 || byName["plugin:named:inline"].Name == "" || byName["plugin:quiet:q"].Name == "" {
		t.Fatalf("entries = %+v, want the readable servers kept", entries)
	}
}

// Claude Code resolves ${CLAUDE_PLUGIN_ROOT} in a stdio server's command,
// args and env (code.claude.com/docs/en/plugins-reference, Environment
// variables).
func TestReadClaudePluginMCPServersExpandsRootInEnv(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	kit := writeClaudePluginInstall(t, claudeDir, "m", "kit", "1", map[string]string{
		".mcp.json": `{"mcpServers":{"svc":{"command":"node","args":["${CLAUDE_PLUGIN_ROOT}/server.js"],` +
			`"env":{"DATA":"${CLAUDE_PLUGIN_ROOT}/data","PLAIN":"x"}}}}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"kit@m": kit})
	entries, err := ReadClaudePluginMCPServersUnder(claudeDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	if svc := entries[0]; svc.Args[0] != kit+"/server.js" || svc.Env["DATA"] != kit+"/data" || svc.Env["PLAIN"] != "x" {
		t.Fatalf("svc = %+v, want the plugin root expanded in args and env", svc)
	}
}
