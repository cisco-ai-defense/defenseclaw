// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// cursorMCPSourcesHome gives the test process a home holding a user
// mcp.json that defines "shared", and the Atlassian plugin, which defines
// "atlassian" and "shared".
func cursorMCPSourcesHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if err := os.MkdirAll(filepath.Join(home, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cursor", "mcp.json"),
		[]byte(`{"mcpServers":{"shared":{"command":"user-shared"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	writeCursorPluginVersion(t, home, "cursor-public", "atlassian", "v1", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"atlassian":{"type":"streamable-http","url":"https://mcp.atlassian.com/v2/mcp"},` +
			`"shared":{"command":"plugin-shared"}}}`,
	})
	return home
}

func TestCursorMCPServersIncludePlugins(t *testing.T) {
	cursorMCPSourcesHome(t)
	cfg := &Config{}

	entries, err := cfg.ReadMCPServersForConnector("cursor")
	if err != nil {
		t.Fatal(err)
	}
	byName := cursorPluginEntriesByName(entries)
	if len(entries) != 2 || byName["atlassian"].SourceScope != "plugin" ||
		byName["atlassian"].URL != "https://mcp.atlassian.com/v2/mcp" {
		t.Fatalf("entries = %+v, want the plugin's atlassian once", entries)
	}
	if byName["shared"].Command != "user-shared" {
		t.Fatalf("shared = %+v, want the mcp.json server", byName["shared"])
	}

	watched, err := cfg.ReadWatchedMCPServers([]string{"cursor"})
	if err != nil {
		t.Fatal(err)
	}
	if got := cursorPluginEntriesByName(watched)["atlassian"]; got.Connector != "cursor" || got.SourceScope != "plugin" {
		t.Fatalf("watched atlassian = %+v", got)
	}

	for name, lookup := range map[string]func(string, string, string) (MCPServerEntry, bool){
		"server": cfg.LookupMCPServerForConnector,
		"tool":   cfg.LookupMCPToolServerForConnector,
	} {
		got, ok := lookup("cursor", "", "atlassian")
		if !ok || got.URL != "https://mcp.atlassian.com/v2/mcp" {
			t.Fatalf("%s lookup = %+v, %v; want the plugin server", name, got, ok)
		}
		if got, ok := lookup("cursor", "", "shared"); !ok || got.Command != "user-shared" {
			t.Fatalf("%s lookup shared = %+v, %v; want the mcp.json server", name, got, ok)
		}
	}
}

func TestCursorPluginPartialReadMatchesUnreadableMCPJSON(t *testing.T) {
	home := cursorMCPSourcesHome(t)
	writeCursorPluginVersion(t, home, "cursor-public", "broken", "v1", time.Now(),
		map[string]string{"mcp.json": `{"mcpServers":`})
	cfg := &Config{}

	entries, err := cfg.ReadMCPServersForConnector("cursor")
	if err != nil || len(entries) != 2 {
		t.Fatalf("ReadMCPServersForConnector = %+v, %v; want the readable servers and no error", entries, err)
	}
	if _, ok := cfg.LookupMCPServerForConnector("cursor", "", "atlassian"); !ok {
		t.Fatal("lookup lost the readable plugin's server")
	}
	entries, err, pluginErr := cfg.ReadMCPServersForSnapshot("cursor")
	if err != nil || pluginErr == nil || len(entries) != 2 {
		t.Fatalf("ReadMCPServersForSnapshot = %+v, %v, %v; want the readable servers and the plugin error", entries, err, pluginErr)
	}

	// An unreadable mcp.json is not a snapshot error today; only plugins are.
	if err := os.RemoveAll(filepath.Join(home, ".cursor", "plugins", "cache", "cursor-public", "broken")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".cursor", "mcp.json"), []byte(`{"mcpServers":`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err, pluginErr = cfg.ReadMCPServersForSnapshot("cursor")
	if err != nil || pluginErr != nil || len(entries) != 2 || cursorPluginEntriesByName(entries)["shared"].Command != "plugin-shared" {
		t.Fatalf("ReadMCPServersForSnapshot = %+v, %v, %v; want the plugin servers and no error", entries, err, pluginErr)
	}
}
