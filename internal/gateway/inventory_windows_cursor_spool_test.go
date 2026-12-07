// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/enterprisehooks"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
)

// A Secure Client Windows gateway projects the Cursor servers the enumerator
// published, mcp.json and plugin servers alike, each under the bare name
// Cursor reports as a hook's mcp_server_name, so an observed tool attaches.
// It reads nothing in the profile. An enrolled account without a record
// leaves Cursor incomplete rather than reporting no servers, and the
// incomplete note keeps the published rows and marks Cursor incomplete.
func TestManagedWindowsInventoryProjectsCursorServersFromTheSpool(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	profileMCP := filepath.Join(home, ".cursor", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(profileMCP), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profileMCP, []byte(`{"mcpServers":{"profile-only":{"command":"node"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	registry := connector.NewRegistry()
	if err := registry.RegisterPlugin(&endpointInventoryPluginConnector{name: "cursor", description: "test"}); err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	const sid = "S-1-5-21-1-2-3-1001"
	raw, err := json.Marshal(managedGuardianAuthorization{
		Version: 1, UpdatedAt: time.Now().UTC().Format(time.RFC3339), OK: true, TargetCount: 1, SuccessCount: 1,
		ProtectedTargets: []managedGuardianAuthorizationTarget{{User: "alice", UserHome: home, SID: sid, Connector: "cursor", OK: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := enterprisehooks.MCPSpoolDir(managed.HookGuardianAuthorizationDir(dataDir), "cursor")
	if filepath.Base(spoolDir) != enterprisehooks.CursorMCPSpoolDirName {
		t.Fatalf("Cursor spool folder %q", spoolDir)
	}
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed.HookGuardianAuthorizationPath(dataDir), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	previousTrust := validateManagedGuardianAuthorization
	t.Cleanup(func() { validateManagedGuardianAuthorization = previousTrust })
	validateManagedGuardianAuthorization = func(string, string) error { return nil }
	windowsConfig := &config.Config{
		DataDir: dataDir, DeploymentMode: string(config.DeploymentModeManagedEnterprise),
		Enterprise:  config.EnterpriseConfig{Profile: managed.ProfileSecureClient},
		AIDiscovery: config.AIDiscoveryConfig{Enabled: true, HomeDirs: []string{home}},
	}
	guard := func(path string) error {
		t.Errorf("the managed Windows inventory checked the profile path %s", path)
		return errors.New("profile")
	}
	project := func(stage string, wantIncomplete bool) map[string]endpointInventoryComponent {
		t.Helper()
		rows, status := perConnectorMCPEntriesForOSWithHomeGuardStatus(windowsConfig, registry, "windows", guard)
		_, cursorIncomplete := status.incompleteConnectors["cursor"]
		if status.partial != wantIncomplete || cursorIncomplete != wantIncomplete {
			t.Fatalf("%s: status %+v, want incomplete %v", stage, status, wantIncomplete)
		}
		byName := map[string]endpointInventoryComponent{}
		for _, row := range rows {
			if row.componentType != "mcp_server" || row.agentConnector != "cursor" {
				t.Fatalf("%s: row %+v", stage, row)
			}
			byName[row.itemName] = row
		}
		return byName
	}

	if rows := project("enrolled without a record", true); len(rows) != 0 {
		t.Fatalf("rows without a record: %v", rows)
	}

	record, err := enterprisehooks.MarshalClaudeMCPSpoolRecord(sid, []config.MCPServerEntry{
		{Name: "sam-cursor-smoke", Command: "python3", Source: `C:\Users\alice\.cursor\mcp.json`, SourceScope: "user"},
		{Name: "atlassian", URL: "https://mcp.atlassian.com/v1/sse", Source: `C:\Users\alice\.cursor\mcp.json`, SourceScope: "user"},
		{Name: "local-test-echo", Command: "node", Source: `C:\Users\alice\.cursor\plugins\cache\m\p\1\.mcp.json`, SourceScope: "plugin"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, sid+".json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(stage string, wantIncomplete bool) {
		t.Helper()
		byName := project(stage, wantIncomplete)
		if len(byName) != 3 {
			t.Fatalf("%s: rows %v, want the three published servers and nothing from the profile", stage, byName)
		}
		for name, scope := range map[string]string{"sam-cursor-smoke": "user", "atlassian": "user", "local-test-echo": "plugin"} {
			row, ok := byName[name]
			if !ok || row.mcpRuntimeServerName != name || row.mcpSourceScope != scope {
				t.Fatalf("%s: %s = %+v, want runtime %q scope %q", stage, name, row, name, scope)
			}
		}
	}
	check("spool without a note", false)

	note, err := enterprisehooks.MarshalMCPSpoolIncomplete(sid, "alice", home, errors.New("Cursor plugin folder is a link"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoolDir, sid+enterprisehooks.MCPSpoolIncompleteSuffix), note, 0o600); err != nil {
		t.Fatal(err)
	}
	check("incomplete note", true)
}
