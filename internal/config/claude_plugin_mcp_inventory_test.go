// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"path/filepath"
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
	if kitTime.SourceScope != "plugin" || kitTime.Disabled || kitTime.Command != filepath.Join(kit, "bin", "time") {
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
	if _, err := (&Config{}).ReadMCPServersForSnapshot("claudecode"); err == nil {
		t.Fatal("snapshot read did not report the plugin failure")
	}
}
