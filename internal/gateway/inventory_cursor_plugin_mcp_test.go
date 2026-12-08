// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
)

func writeCursorInventoryFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func cursorPluginInventoryRows(t *testing.T, home string) (map[string]endpointInventoryComponent, perConnectorMCPReadStatus) {
	t.Helper()
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "cursor", description: "test"}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}}}
	rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(cfg, registry, "darwin", func(string) error { return nil })
	scope := endpointInventoryScopeKey(home)
	byName := make(map[string]endpointInventoryComponent)
	for _, row := range rows {
		if row.id == endpointInventoryComponentID("mcp-entry", "cursor/"+scope+"/"+row.itemName) {
			byName[row.itemName] = row
		}
	}
	return byName, status
}

func TestCursorPluginMCPServerJoinsObservedTools(t *testing.T) {
	// The daemon-home pass reads the process home; keep it empty.
	daemonHome := t.TempDir()
	t.Setenv("HOME", daemonHome)
	t.Setenv("USERPROFILE", daemonHome)
	home := t.TempDir()
	writeCursorInventoryFile(t, filepath.Join(home, ".cursor", "mcp.json"),
		`{"mcpServers":{"shared":{"command":"/usr/local/bin/user-shared"}}}`)
	pluginRoot := filepath.Join(home, ".cursor", "plugins", "cache", "cursor-public", "atlassian", "9de1ab43")
	writeCursorInventoryFile(t, filepath.Join(pluginRoot, ".cache-complete"), "")
	writeCursorInventoryFile(t, filepath.Join(pluginRoot, "mcp.json"),
		`{"mcpServers":{"atlassian":{"type":"streamable-http","url":"https://mcp.atlassian.com/v2/mcp"},"shared":{"command":"plugin-shared"}}}`)

	rows, status := cursorPluginInventoryRows(t, home)
	if status.partial {
		t.Fatalf("status = %+v", status)
	}
	server, ok := rows["atlassian"]
	if !ok {
		t.Fatalf("rows = %+v, want the plugin's server", rows)
	}
	if server.mcpRuntimeServerName != "atlassian" || server.mcpSourceScope != "plugin" || !server.mcpIsRemote ||
		server.mcpURLHost != "mcp.atlassian.com" || server.agentConnector != "cursor" {
		t.Fatalf("server = %+v", server)
	}
	if shared := rows["shared"]; shared.mcpCommandBasename != "user-shared" || shared.mcpSourceScope == "plugin" {
		t.Fatalf("shared = %+v, want the mcp.json server to keep its name", shared)
	}

	// afterMCPExecution carries Cursor's native mcp_server_name; the observed
	// tool row must join this server on it.
	observedServer, tool, valid := exactMCPToolResource("getJiraIssue", "atlassian")
	if !valid || tool != "getJiraIssue" || observedServer != server.mcpRuntimeServerName {
		t.Fatalf("observed server=%q tool=%q valid=%t, want runtime name %q", observedServer, tool, valid, server.mcpRuntimeServerName)
	}
}

func TestCursorPluginMCPSnapshotCompleteness(t *testing.T) {
	daemonHome := t.TempDir()
	t.Setenv("HOME", daemonHome)
	t.Setenv("USERPROFILE", daemonHome)
	home := t.TempDir()
	writeCursorInventoryFile(t, filepath.Join(home, ".cursor", "mcp.json"),
		`{"mcpServers":{"linear":{"url":"https://mcp.linear.app/mcp"}}}`)
	pluginRoot := filepath.Join(home, ".cursor", "plugins", "cache", "cursor-public", "atlassian", "9de1ab43")
	writeCursorInventoryFile(t, filepath.Join(pluginRoot, ".cache-complete"), "")
	brokenRoot := filepath.Join(home, ".cursor", "plugins", "cache", "acme", "broken", "v1")
	writeCursorInventoryFile(t, filepath.Join(brokenRoot, ".cache-complete"), "")
	writeCursorInventoryFile(t, filepath.Join(brokenRoot, "mcp.json"), `{"mcpServers":`)
	writeCursorInventoryFile(t, filepath.Join(pluginRoot, "mcp.json"),
		`{"mcpServers":{"atlassian":{"url":"https://mcp.atlassian.com/v2/mcp"}}}`)

	rows, status := cursorPluginInventoryRows(t, home)
	if _, incomplete := status.incompleteConnectors["cursor"]; !status.partial || !incomplete {
		t.Fatalf("status = %+v, want a broken plugin to keep the Cursor collection incomplete", status)
	}
	if _, ok := rows["linear"]; !ok {
		t.Fatalf("rows = %+v, want readable servers kept", rows)
	}
	if _, ok := rows["atlassian"]; !ok {
		t.Fatalf("rows = %+v, want readable plugin servers kept", rows)
	}

	if err := os.RemoveAll(filepath.Join(home, ".cursor", "plugins", "cache")); err != nil {
		t.Fatal(err)
	}
	rows, status = cursorPluginInventoryRows(t, home)
	if status.partial {
		t.Fatalf("status = %+v, want an uninstalled plugin to leave a complete snapshot", status)
	}
	if _, ok := rows["atlassian"]; ok {
		t.Fatalf("rows = %+v, want the uninstalled plugin's server gone", rows)
	}
	if _, ok := rows["linear"]; !ok {
		t.Fatalf("rows = %+v", rows)
	}
}

// The daemon-home pass reads plugins through the Cursor reader every other
// MCP consumer uses, so each plugin server is one row.
func TestCursorPluginMCPDaemonHomeRows(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	writeCursorInventoryFile(t, filepath.Join(home, ".cursor", "mcp.json"),
		`{"mcpServers":{"shared":{"command":"/usr/local/bin/user-shared"}}}`)
	pluginRoot := filepath.Join(home, ".cursor", "plugins", "cache", "cursor-public", "atlassian", "9de1ab43")
	writeCursorInventoryFile(t, filepath.Join(pluginRoot, ".cache-complete"), "")
	writeCursorInventoryFile(t, filepath.Join(pluginRoot, "mcp.json"),
		`{"mcpServers":{"atlassian":{"url":"https://mcp.atlassian.com/v2/mcp"},"shared":{"command":"plugin-shared"}}}`)
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "cursor", description: "test"}); err != nil {
		t.Fatal(err)
	}
	read := func() (map[string][]endpointInventoryComponent, perConnectorMCPReadStatus) {
		rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(&config.Config{}, registry, "darwin", func(string) error { return nil })
		byName := make(map[string][]endpointInventoryComponent)
		for _, row := range rows {
			byName[row.itemName] = append(byName[row.itemName], row)
		}
		return byName, status
	}

	rows, status := read()
	if status.partial || len(rows["atlassian"]) != 1 || len(rows["shared"]) != 1 {
		t.Fatalf("rows = %+v, status = %+v; want one row per server", rows, status)
	}
	if got := rows["atlassian"][0]; got.mcpRuntimeServerName != "atlassian" || got.mcpSourceScope != "plugin" ||
		got.id != endpointInventoryComponentID("mcp-entry", "cursor//atlassian") {
		t.Fatalf("atlassian = %+v", got)
	}
	if got := rows["shared"][0]; got.mcpCommandBasename != "user-shared" {
		t.Fatalf("shared = %+v, want the mcp.json server", got)
	}

	brokenRoot := filepath.Join(home, ".cursor", "plugins", "cache", "acme", "broken", "v1")
	writeCursorInventoryFile(t, filepath.Join(brokenRoot, ".cache-complete"), "")
	writeCursorInventoryFile(t, filepath.Join(brokenRoot, "mcp.json"), `{"mcpServers":`)
	rows, status = read()
	if _, incomplete := status.incompleteConnectors["cursor"]; !incomplete || len(rows["atlassian"]) != 1 {
		t.Fatalf("rows = %+v, status = %+v; want the readable rows and an incomplete Cursor collection", rows, status)
	}
}
