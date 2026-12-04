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

// pluginMCPInventoryRows reads the per-home MCP rows of connectors for home,
// keyed by connector and item name, with the daemon home left empty.
func pluginMCPInventoryRows(t *testing.T, home string, connectors ...string) (map[string][]endpointInventoryComponent, perConnectorMCPReadStatus) {
	t.Helper()
	registry := connector.NewRegistry()
	for _, name := range connectors {
		if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: name, description: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{AIDiscovery: config.AIDiscoveryConfig{HomeDirs: []string{home}}}
	rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(cfg, registry, "darwin", func(string) error { return nil })
	scope := endpointInventoryScopeKey(home)
	byName := make(map[string][]endpointInventoryComponent)
	for _, row := range rows {
		if row.id == endpointInventoryComponentID("mcp-entry", row.agentConnector+"/"+scope+"/"+row.itemName) {
			byName[row.agentConnector+"/"+row.itemName] = append(byName[row.agentConnector+"/"+row.itemName], row)
		}
	}
	return byName, status
}

func emptyDaemonHome(t *testing.T) {
	t.Helper()
	daemonHome := t.TempDir()
	t.Setenv("HOME", daemonHome)
	t.Setenv("USERPROFILE", daemonHome)
	t.Setenv("CODEX_HOME", filepath.Join(daemonHome, ".codex"))
	if _, set := os.LookupEnv("CLAUDE_CONFIG_DIR"); set {
		t.Skip("CLAUDE_CONFIG_DIR redirects Claude Code away from the home under test")
	}
}

func writeCodexInventoryHome(t *testing.T, home string) {
	t.Helper()
	writeCursorInventoryFile(t, filepath.Join(home, ".codex", "config.toml"), `
[plugins."unified-computer-use@openai-bundled"]
enabled = true

[plugins."codex-app-tools@openai-bundled"]
enabled = true

[plugins."computer-use@openai-bundled"]
enabled = true

[mcp_servers.sam-codex-smoke]
command = "/opt/homebrew/bin/python3"
args = ["/private/tmp/sam-cursor-smoke/server.py"]

[mcp_servers.node_repl]
command = "/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl"
`)
	bundled := filepath.Join(home, ".codex", "plugins", "cache", "openai-bundled")
	writeCursorInventoryFile(t, filepath.Join(bundled, "unified-computer-use", "26.1123.101703", ".codex-plugin", "plugin.json"),
		`{"name":"unified-computer-use","mcpServers":"./.mcp.json"}`)
	writeCursorInventoryFile(t, filepath.Join(bundled, "unified-computer-use", "26.1123.101703", ".mcp.json"),
		`{"mcpServers":{"cua_repl":{"command":"/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl","args":["--require-browser-access"],"enabled":true}}}`)
	writeCursorInventoryFile(t, filepath.Join(bundled, "codex-app-tools", "26.1123.101703", ".codex-plugin", "plugin.json"),
		`{"name":"codex-app-tools","mcpServers":"./.mcp.json"}`)
	writeCursorInventoryFile(t, filepath.Join(bundled, "codex-app-tools", "26.1123.101703", ".mcp.json"),
		`{"mcpServers":{"codex_app":{"command":"/x/launch_codex_app_tools_mcp","args":["./server.mjs"],"enabled":false}}}`)
	writeCursorInventoryFile(t, filepath.Join(bundled, "computer-use", "1.0.1002056", ".codex-plugin", "plugin.json"),
		`{"name":"computer-use","skills":"./skills/"}`)
}

func TestCodexInventoryServerRowsJoinObservedTools(t *testing.T) {
	emptyDaemonHome(t)
	home := t.TempDir()
	writeCodexInventoryHome(t, home)

	rows, status := pluginMCPInventoryRows(t, home, "codex")
	if status.partial {
		t.Fatalf("status = %+v", status)
	}
	for _, name := range []string{"sam-codex-smoke", "node_repl", "cua_repl", "codex_app"} {
		if got := len(rows["codex/"+name]); got != 1 {
			t.Fatalf("%s rows = %d (%+v), want exactly one", name, got, rows)
		}
	}
	if len(rows) != 4 {
		t.Fatalf("rows = %+v, want four Codex servers", rows)
	}
	smoke := rows["codex/sam-codex-smoke"][0]
	// Identity, item name and product stay the configured name, so the
	// component (and resource) id does not change.
	if smoke.itemName != "sam-codex-smoke" || smoke.product != "sam-codex-smoke" ||
		smoke.id != endpointInventoryComponentID("mcp-entry", "codex/"+endpointInventoryScopeKey(home)+"/sam-codex-smoke") {
		t.Fatalf("sam-codex-smoke = %+v", smoke)
	}
	for tool, server := range map[string]endpointInventoryComponent{
		"mcp__sam_codex_smoke__status_check":     smoke,
		"mcp__cua_repl__js":                      rows["codex/cua_repl"][0],
		"mcp__codex_app__update_running_summary": rows["codex/codex_app"][0],
		"mcp__node_repl__js":                     rows["codex/node_repl"][0],
	} {
		observed, _, valid := exactMCPToolResource(tool, "")
		if !valid || observed != server.mcpRuntimeServerName {
			t.Fatalf("%s observed as %q (valid=%t), server %q emits runtime %q", tool, observed, valid, server.itemName, server.mcpRuntimeServerName)
		}
	}
	if cua := rows["codex/cua_repl"][0]; cua.mcpSourceScope != "plugin" || !cua.active || cua.mcpDisabled == nil || *cua.mcpDisabled {
		t.Fatalf("cua_repl = %+v", cua)
	}
	if app := rows["codex/codex_app"][0]; app.mcpSourceScope != "plugin" || app.active || app.mcpDisabled == nil || !*app.mcpDisabled {
		t.Fatalf("codex_app = %+v, want a disabled plugin server row", app)
	}
}

func TestCodexInventoryPluginReadFailureIsPartial(t *testing.T) {
	emptyDaemonHome(t)
	home := t.TempDir()
	writeCodexInventoryHome(t, home)
	writeCursorInventoryFile(t, filepath.Join(home, ".codex", "plugins", "cache", "openai-bundled", "codex-app-tools", "26.1123.101703", ".mcp.json"), `{`)
	rows, status := pluginMCPInventoryRows(t, home, "codex")
	if _, incomplete := status.incompleteConnectors["codex"]; !status.partial || !incomplete {
		t.Fatalf("status = %+v, want the Codex collection incomplete", status)
	}
	if len(rows["codex/sam-codex-smoke"]) != 1 || len(rows["codex/cua_repl"]) != 1 || len(rows["codex/codex_app"]) != 0 {
		t.Fatalf("rows = %+v, want readable servers kept", rows)
	}
}

// Two configured names that a connector reports alike both keep their rows;
// the cloud sees one runtime name on two servers and treats it as ambiguous.
func TestCollapsingRuntimeNamesKeepBothServerRows(t *testing.T) {
	emptyDaemonHome(t)
	home := t.TempDir()
	writeCursorInventoryFile(t, filepath.Join(home, ".codex", "config.toml"),
		"[mcp_servers.acme-notes]\ncommand = \"node\"\n\n[mcp_servers.acme_notes]\ncommand = \"uvx\"\n")
	rows, _ := pluginMCPInventoryRows(t, home, "codex")
	dash, under := rows["codex/acme-notes"], rows["codex/acme_notes"]
	if len(dash) != 1 || len(under) != 1 || dash[0].id == under[0].id ||
		dash[0].mcpRuntimeServerName != "acme_notes" || under[0].mcpRuntimeServerName != "acme_notes" {
		t.Fatalf("rows = %+v", rows)
	}
}

func TestClaudeCodePluginInventoryRowJoinsObservedTools(t *testing.T) {
	emptyDaemonHome(t)
	home := t.TempDir()
	claudeDir := filepath.Join(home, ".claude")
	install := filepath.Join(claudeDir, "plugins", "cache", "usm", "usm-kit", "1.0.0")
	writeCursorInventoryFile(t, filepath.Join(install, ".mcp.json"), `{"mcpServers":{"kit-time":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/time"}}}`)
	writeCursorInventoryFile(t, filepath.Join(claudeDir, "plugins", "installed_plugins.json"),
		`{"version":2,"plugins":{"usm-kit@usm":[{"installPath":`+jsonQuote(install)+`,"version":"1.0.0"}]}}`)
	writeCursorInventoryFile(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"acme.notes":{"command":"notes"}}}`)

	rows, status := pluginMCPInventoryRows(t, home, "claudecode")
	if status.partial {
		t.Fatalf("status = %+v", status)
	}
	plugin := rows["claudecode/plugin:usm-kit:kit-time"]
	if len(plugin) != 1 || plugin[0].mcpSourceScope != "plugin" || plugin[0].mcpRuntimeServerName != "plugin_usm-kit_kit-time" {
		t.Fatalf("rows = %+v", rows)
	}
	observed, _, valid := exactMCPToolResource("mcp__plugin_usm-kit_kit-time__get_current_time", "")
	if !valid || observed != plugin[0].mcpRuntimeServerName {
		t.Fatalf("observed %q, server runtime %q", observed, plugin[0].mcpRuntimeServerName)
	}
	if dotted := rows["claudecode/acme.notes"]; len(dotted) != 1 || dotted[0].mcpRuntimeServerName != "acme_notes" {
		t.Fatalf("acme.notes = %+v", dotted)
	}

	writeCursorInventoryFile(t, filepath.Join(install, ".mcp.json"), `{`)
	rows, status = pluginMCPInventoryRows(t, home, "claudecode")
	if _, incomplete := status.incompleteConnectors["claudecode"]; !incomplete || len(rows["claudecode/acme.notes"]) != 1 {
		t.Fatalf("rows = %+v status = %+v, want an incomplete Claude Code collection", rows, status)
	}
}

func TestCursorRuntimeServerNameUnchanged(t *testing.T) {
	rows := endpointMCPComponentsFromConnectorServers("cursor", []config.MCPServerEntry{{Name: "sam-cursor-smoke", Command: "python3"}, {Name: "a.b", Command: "x"}}, nil)
	for _, row := range rows {
		if row.mcpRuntimeServerName != row.itemName {
			t.Fatalf("cursor row %q emits runtime %q", row.itemName, row.mcpRuntimeServerName)
		}
	}
	legacy := endpointMCPComponentsFromServers([]config.MCPServerEntry{{Name: "acme-notes", Command: "x"}}, nil)
	if len(legacy) != 1 || legacy[0].mcpRuntimeServerName != "acme-notes" {
		t.Fatalf("legacy rows = %+v", legacy)
	}
}
