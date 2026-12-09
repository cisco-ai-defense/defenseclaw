// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const testUTF8BOM = "\xef\xbb\xbf"

// prependBOM rewrites path with a UTF-8 BOM in front, as Windows PowerShell
// 5.1 Set-Content -Encoding UTF8 and some editors save JSON.
func prependBOM(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte(testUTF8BOM), data...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadClaudePluginMCPServersAcceptsUTF8BOM(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	kit := writeClaudePluginInstall(t, claudeDir, "usm", "usm-kit", "1.0.0", map[string]string{
		".mcp.json": testUTF8BOM + `{"mcpServers":{"kit-time":{"command":"time"}}}`,
	})
	off := writeClaudePluginInstall(t, claudeDir, "usm", "off-kit", "1.0.0", map[string]string{
		".claude-plugin/plugin.json": testUTF8BOM + `{"name":"off-kit","mcpServers":{"notes":{"url":"https://notes.example/mcp"}}}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"usm-kit@usm": kit, "off-kit@usm": off})
	prependBOM(t, filepath.Join(claudeDir, "plugins", "installed_plugins.json"))
	writeCodexPluginTestFile(t, filepath.Join(claudeDir, "settings.json"),
		testUTF8BOM+`{"enabledPlugins":{"usm-kit@usm":true,"off-kit@usm":false}}`)

	entries, err := ReadClaudePluginMCPServersUnder(claudeDir)
	if err != nil {
		t.Fatalf("err = %v, want BOM-prefixed plugin files read", err)
	}
	byName := codexEntriesByName(entries)
	if kitTime, ok := byName["plugin:usm-kit:kit-time"]; !ok || kitTime.Disabled {
		t.Fatalf("entries = %+v, want plugin:usm-kit:kit-time enabled", entries)
	}
	// Disabled proves settings.json enabledPlugins was parsed, not skipped.
	if notes, ok := byName["plugin:off-kit:notes"]; !ok || !notes.Disabled {
		t.Fatalf("entries = %+v, want plugin:off-kit:notes kept and disabled", entries)
	}

	if hooks := codexEntriesByName(claudePluginMCPServers(claudeDir)); len(hooks) == 0 {
		t.Fatal("hook lookup listed no plugin servers from a BOM-prefixed installed_plugins.json")
	}
}

func TestReadCodexPluginMCPServersAcceptsUTF8BOM(t *testing.T) {
	home := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), "[plugins.\"kit@local\"]\nenabled = true\n")
	writeCodexPluginVersion(t, home, "local", "kit", "1.0.0", map[string]string{
		".codex-plugin/plugin.json": testUTF8BOM + `{"name":"kit","mcpServers":"./.mcp.json"}`,
		".mcp.json":                 testUTF8BOM + `{"mcpServers":{"kit-notes":{"command":"notes"}}}`,
	})
	entries, err := ReadCodexPluginMCPServersUnderHome(home)
	if err != nil || len(entries) != 1 || entries[0].Name != "kit-notes" {
		t.Fatalf("entries=%+v err=%v, want kit-notes from BOM-prefixed plugin files", entries, err)
	}
}

func TestReadCursorPluginMCPServersAcceptsUTF8BOM(t *testing.T) {
	home := t.TempDir()
	writeCursorPluginVersion(t, home, "acme", "files", "v1", time.Now(), map[string]string{
		".cursor-plugin/plugin.json": testUTF8BOM + `{"name":"files","mcpServers":"config/servers.json"}`,
		"config/servers.json":        testUTF8BOM + `{"mcpServers":{"from-file":{"command":"file-mcp"}}}`,
	})
	writeCursorPluginVersion(t, home, "acme", "plain", "v1", time.Now(), map[string]string{
		"mcp.json": testUTF8BOM + `{"mcpServers":{"plain-root":{"command":"plain"}}}`,
	})
	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatalf("err = %v, want BOM-prefixed plugin files read", err)
	}
	byName := cursorPluginEntriesByName(entries)
	if byName["from-file"].Command != "file-mcp" || byName["plain-root"].Command != "plain" {
		t.Fatalf("entries = %+v, want from-file and plain-root", entries)
	}
}

// The managed Windows enumerator supplies its own ReadFile; a BOM it returns
// is stripped the same way.
func TestPluginReadersStripUTF8BOMFromGivenFileAccess(t *testing.T) {
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	kit := writeClaudePluginInstall(t, claudeDir, "usm", "usm-kit", "1.0.0", map[string]string{
		".mcp.json": `{"mcpServers":{"kit-time":{"command":"time"}}}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"usm-kit@usm": kit})
	writeCodexPluginTestFile(t, filepath.Join(claudeDir, "settings.json"), `{"enabledPlugins":{"usm-kit@usm":true}}`)
	withBOM := PluginFileAccess{ReadFile: func(_, path string, limit int64) ([]byte, error) {
		data, err := readMCPConfigFile(path, limit)
		if err != nil {
			return nil, err
		}
		return append([]byte(testUTF8BOM), data...), nil
	}}
	entries, err := ReadClaudePluginMCPServersUnderWith(claudeDir, withBOM)
	if err != nil || len(entries) != 1 || entries[0].Name != "plugin:usm-kit:kit-time" {
		t.Fatalf("entries=%+v err=%v, want kit-time read through a BOM-returning ReadFile", entries, err)
	}
}
