// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// An enrolled account's Cursor servers and Claude Code plugin servers are
// published for inventory only, and a server its agent does not start is
// not scanned: the standalone watcher admits none of them, and a Cursor
// record that says mcp.json could not be read refuses nothing. They stay in
// the inventory. A Claude Code plugin tool call is not held by a pending
// admission, while a listed server of the same account is.
func TestEnrolledWatcherAdmitsNoInventoryOnlyOrDisabledServer(t *testing.T) {
	restore := validateManagedGuardianAuthorization
	validateManagedGuardianAuthorization = func(string, string) error { return nil }
	savedSpool := agentHookMCPFromEnrolledSpool
	agentHookMCPFromEnrolledSpool = func(*config.Config) bool { return true }
	t.Cleanup(func() {
		validateManagedGuardianAuthorization = restore
		agentHookMCPFromEnrolledSpool = savedSpool
		publishMCPStatesUnreadable(nil)
	})
	root := t.TempDir()
	alice, bob := filepath.Join(root, "alice"), filepath.Join(root, "bob")
	const aliceSID, bobSID = "S-1-5-21-1-1001", "S-1-5-21-1-1002"
	dataDir := filepath.Join(root, "data")
	var targets []map[string]any
	for _, connectorName := range []string{"claudecode", "codex", "cursor"} {
		targets = append(targets, map[string]any{"user": "alice", "user_home": alice, "sid": aliceSID, "connector": connectorName, "ok": true})
	}
	targets = append(targets, map[string]any{"user": "bob", "user_home": bob, "sid": bobSID, "connector": "cursor", "ok": true})
	raw, _ := json.Marshal(map[string]any{
		"version": 1, "updated_at": time.Now().UTC().Format(time.RFC3339), "ok": true,
		"target_count": len(targets), "success_count": len(targets), "failure_count": 0, "protected_targets": targets,
	})
	authorizationDir := managed.HookGuardianAuthorizationDir(dataDir)
	write := func(connectorName, sid string, data []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		dir := enterprisehooks.MCPSpoolDir(authorizationDir, connectorName)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sid+".json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(authorizationDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed.HookGuardianAuthorizationPath(dataDir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(aliceSID, []config.MCPServerEntry{
		{Name: "notes", Command: "node", SourceScope: "user"},
		{Name: "plugin:usm-kit:kit-time", Command: "time", SourceScope: "plugin"},
		{Name: "off", Command: "off", SourceScope: "user", Disabled: true},
	})
	write("claudecode", aliceSID, data, err)
	data, err = enterprisehooks.MarshalClaudeMCPSpoolRecord(aliceSID, []config.MCPServerEntry{
		{Name: "cua_repl", Command: "node_repl", SourceScope: "plugin"},
		{Name: "codex_app", Command: "launch", SourceScope: "plugin", Disabled: true},
	})
	write("codex", aliceSID, data, err)
	data, err = enterprisehooks.MarshalClaudeMCPSpoolRecord(aliceSID, []config.MCPServerEntry{
		{Name: "atlassian", URL: "https://mcp.atlassian.com/v2/mcp", SourceScope: "plugin"},
	})
	write("cursor", aliceSID, data, err)
	data, err = enterprisehooks.MarshalClaudeMCPSpoolUnreadable(bobSID, enterprisehooks.ClaudeStateUnreadable{
		User: "bob", Home: bob, Path: filepath.Join(bob, ".cursor", "mcp.json"), Reason: "access denied",
	})
	write("cursor", bobSID, data, err)

	set := resolveEnrolledWatchSet(&config.Config{DataDir: dataDir}, connector.NewDefaultRegistry(),
		config.GatewayWatcherConfig{Enabled: true}, filepath.Join(root, "service"))
	servers, _ := set.live.list()
	admitted := map[string]bool{}
	for _, server := range servers {
		admitted[server.Connector+"/"+server.Name] = true
	}
	if len(servers) != 2 || !admitted["claudecode/notes"] || !admitted["codex/cua_repl"] {
		t.Fatalf("admitted %+v, want only claudecode/notes and codex/cua_repl", servers)
	}
	if _, ok := set.mcpUnreadable[mcpUnreadableKey("cursor", bob)]; ok || len(set.mcpUnreadable) != 0 {
		t.Fatalf("unreadable %+v, want no Cursor state recorded", set.mcpUnreadable)
	}

	publishMCPStatesUnreadable(set.mcpUnreadable)
	cfg := &config.Config{AssetPolicy: config.DefaultAssetPolicy()}
	cfg.Guardrail.Mode = "action"
	cfg.Guardrail.RulePack = "strict"
	api := &APIServer{scannerCfg: cfg}
	api.SetMCPAdmissionPending(func(connectorName, server, home, _ string) (string, bool) {
		for _, listed := range servers {
			if listed.Connector == connectorName && listed.Home == home &&
				(listed.Name == server || config.MCPToolServerName(listed.Connector, listed.Name) == server) {
				return listed.Name, true
			}
		}
		return "", false
	})
	asAlice := withManagedHookPeer(context.Background(), managedHookPeer{UID: 1001, Home: alice})
	pluginCall := claudeCodeHookRequest{HookEventName: "PreToolUse", ToolName: "mcp__plugin_usm-kit_kit-time__get_current_time"}
	if decision, refused := api.claudeCodeMCPAssetDecision(asAlice, pluginCall); refused {
		t.Fatalf("Claude Code plugin tool call refused: %+v", decision)
	}
	userCall := claudeCodeHookRequest{HookEventName: "PreToolUse", ToolName: "mcp__notes__read"}
	if decision, refused := api.claudeCodeMCPAssetDecision(asAlice, userCall); !refused || decision.Action != "block" {
		t.Fatalf("listed server with its scan pending: refused=%v %+v, want the call held", refused, decision)
	}
	asBob := withManagedHookPeer(context.Background(), managedHookPeer{UID: 1002, Home: bob})
	cursorCall := agentHookRequest{ConnectorName: "cursor", HookEventName: "preToolUse", ToolName: "MCP:atlassian:getJiraIssue",
		Payload: map[string]interface{}{"mcp_server_name": "atlassian"}}
	if decision, refused := api.agentHookMCPAssetDecision(asBob, cursorCall); refused {
		t.Fatalf("Cursor tool call refused for an unreadable inventory: %+v", decision)
	}

	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "claudecode", description: "test"}); err != nil {
		t.Fatal(err)
	}
	inventoryConfig := &config.Config{
		DataDir: dataDir, DeploymentMode: string(config.DeploymentModeManagedEnterprise),
		Enterprise:  config.EnterpriseConfig{Profile: managed.ProfileStandalone},
		AIDiscovery: config.AIDiscoveryConfig{Enabled: true, HomeDirs: []string{alice}},
	}
	rows, _ := perConnectorMCPEntriesForOSWithHomeGuardStatus(inventoryConfig, registry, "windows", func(string) error { return nil })
	inventory := map[string]bool{}
	for _, row := range rows {
		inventory[row.itemName] = true
	}
	if !inventory["plugin:usm-kit:kit-time"] || !inventory["off"] {
		t.Fatalf("inventory rows %v, want the plugin and the disabled server kept", inventory)
	}
}
